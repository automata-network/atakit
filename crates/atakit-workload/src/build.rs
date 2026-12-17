use std::path::PathBuf;

use atakit_core::{ArchiveCompression, ProgressReporter};

use crate::archive::{self, StagingDir};
use crate::config::{ImageSource, WorkloadConfig};
use crate::data::DataRoots;
use crate::hash;
use crate::image::ContainerEngine;
use crate::image_meta;
use crate::manifest::{self, ManifestImage};
use crate::validate;
use crate::WorkloadError;

/// Options for `build_workload`.
pub struct BuildOptions {
    /// Root directory for image build contexts and package data.
    pub workload_dir: PathBuf,
    /// Config file, absolute or relative to `workload_dir`.
    /// Defaults to `atakit-workload.toml` within that directory.
    pub config_file: Option<PathBuf>,
    /// Fingerprint of the publishing key: `0x` followed by 64 lowercase
    /// hexadecimal characters.
    ///
    /// Required rather than optional. It is written into the measured manifest
    /// and so into PCR23, and the workload's identifier cannot be computed
    /// without it; a build that defaulted it would produce an archive whose
    /// identifier is registered to nobody.
    pub publisher: String,
    /// Output directory for the `.atawl` file. Defaults to `workload_dir`.
    pub output_dir: Option<PathBuf>,
    /// Explicit container engine override.
    pub engine: Option<ContainerEngine>,
    /// Show verbose output from container commands.
    pub verbose: bool,
    /// Legacy compression option. All values produce a zstd archive.
    pub compression: ArchiveCompression,
    /// Root for logical measured-data paths. Defaults to
    /// `<workload_dir>/measured-data`.
    pub measured_data_root: Option<PathBuf>,
    /// Root for logical unmeasured-data declarations. Defaults to
    /// `<workload_dir>/unmeasured-data`.
    pub unmeasured_data_root: Option<PathBuf>,
}

/// Result of a successful build.
pub struct BuildResult {
    /// Path to the created `.atawl` archive.
    pub archive_path: PathBuf,
    /// SHA-256 hash of the archive file.
    pub archive_hash: String,
    /// Workload name.
    pub name: String,
    /// Workload version.
    pub version: String,
    /// Number of container images in the archive.
    pub image_count: usize,
    /// Number of measured-data files.
    pub measured_file_count: usize,
}

/// Build a workload: parse config, resolve images, stage files, create archive.
pub async fn build_workload(
    opts: &BuildOptions,
    progress: &dyn ProgressReporter,
) -> Result<BuildResult, WorkloadError> {
    build_workload_with_builder(opts, progress, None).await
}

/// Build a workload using an explicitly selected Docker builder.
pub async fn build_workload_with_builder(
    opts: &BuildOptions,
    progress: &dyn ProgressReporter,
    builder: Option<&str>,
) -> Result<BuildResult, WorkloadError> {
    // 1. Parse config
    let handle = progress.create("Reading workload config...", 0);
    let config = match &opts.config_file {
        Some(file) => WorkloadConfig::from_file(&opts.workload_dir.join(file))?,
        None => WorkloadConfig::from_dir(&opts.workload_dir)?,
    };
    handle.finish();

    build_workload_with_config(opts, config, progress, builder).await
}

/// Build a workload from an already parsed configuration and optional Docker builder.
pub async fn build_workload_with_config(
    opts: &BuildOptions,
    config: WorkloadConfig,
    progress: &dyn ProgressReporter,
    builder: Option<&str>,
) -> Result<BuildResult, WorkloadError> {
    let workload_dir = &opts.workload_dir;
    let output_dir = opts.output_dir.as_deref().unwrap_or(workload_dir);

    let name = config.workload.name.clone();
    let version = config.workload.version.clone();
    let data_roots = DataRoots::resolve(
        workload_dir,
        opts.measured_data_root.as_ref(),
        opts.unmeasured_data_root.as_ref(),
    );

    // 2. Validate
    let handle = progress.create("Validating config...", 0);
    let warnings = validate::validate_config_with_roots(&config, workload_dir, &data_roots)?;
    handle.finish();
    for w in &warnings {
        tracing::warn!("{}", w);
    }

    // 3. Create staging directory
    let temp_dir = tempfile::tempdir().map_err(WorkloadError::Io)?;
    let staging = StagingDir::create(temp_dir.path(), &name)?;

    // 4. Resolve image
    let resolved_image = manifest::resolve_image_ref(&config.workload.image, &name, &version);
    let tar_name = archive::image_tar_name(&name);
    let mut image_count = 0;

    match &config.workload.image {
        ImageSource::Registry(reference) => {
            let engine = resolve_engine(opts).await?;
            let handle = progress.create(&format!("Pulling {reference}..."), 0);
            engine.pull_image(reference).await?;
            engine
                .save_image(reference, &staging.image_tar_path(&tar_name))
                .await?;
            handle.finish();
            image_count += 1;
        }
        ImageSource::Build {
            build,
            containerfile,
            args,
        } => {
            let engine = resolve_engine(opts).await?;
            let handle = progress.create(&format!("Building {resolved_image}..."), 0);
            let context = workload_dir.join(build);
            engine
                .build_image_with_builder(
                    &context,
                    containerfile.as_deref(),
                    &resolved_image,
                    args,
                    opts.verbose,
                    builder,
                )
                .await?;
            engine
                .save_image(&resolved_image, &staging.image_tar_path(&tar_name))
                .await?;
            handle.finish();
            image_count += 1;
        }
        ImageSource::File { file } => {
            let src = workload_dir.join(file);
            let handle = progress.create(&format!("Loading {file}..."), 0);
            staging.stage_image_file(&src, &tar_name)?;
            handle.finish();
            image_count += 1;
        }
    }

    // 4b. Build dependency images (sorted by name for determinism).
    let mut dep_names: Vec<_> = config.dependencies.keys().collect();
    dep_names.sort();
    for dep_name in &dep_names {
        let dep = &config.dependencies[*dep_name];
        let dep_resolved = manifest::resolve_image_ref(&dep.image, dep_name, &version);
        let dep_tar = archive::image_tar_name(dep_name);

        match &dep.image {
            ImageSource::Registry(reference) => {
                let engine = resolve_engine(opts).await?;
                let handle = progress.create(&format!("Pulling {reference} ({dep_name})..."), 0);
                engine.pull_image(reference).await?;
                engine
                    .save_image(reference, &staging.image_tar_path(&dep_tar))
                    .await?;
                handle.finish();
                image_count += 1;
            }
            ImageSource::Build {
                build,
                containerfile,
                args,
            } => {
                let engine = resolve_engine(opts).await?;
                let handle =
                    progress.create(&format!("Building {dep_resolved} ({dep_name})..."), 0);
                let context = workload_dir.join(build);
                engine
                    .build_image_with_builder(
                        &context,
                        containerfile.as_deref(),
                        &dep_resolved,
                        args,
                        opts.verbose,
                        builder,
                    )
                    .await?;
                engine
                    .save_image(&dep_resolved, &staging.image_tar_path(&dep_tar))
                    .await?;
                handle.finish();
                image_count += 1;
            }
            ImageSource::File { file } => {
                let src = workload_dir.join(file);
                let handle = progress.create(&format!("Loading {file} ({dep_name})..."), 0);
                staging.stage_image_file(&src, &dep_tar)?;
                handle.finish();
                image_count += 1;
            }
        }
    }

    // 5. Collect measured-data (from [package] section)
    let measured_paths = config.measured_data_paths();
    let measured_file_count = if measured_paths.is_empty() {
        0
    } else {
        let handle = progress.create("Collecting measured-data...", 0);
        let count = staging.stage_measured_data(measured_paths, &data_roots.measured)?;
        handle.finish();
        count
    };

    // 6. Resolve environment (workload + dependencies)
    let environment = manifest::resolve_environment(
        &config.workload.env_file,
        &config.workload.environment,
        workload_dir,
    )?;
    let mut dep_environments = std::collections::BTreeMap::new();
    for dep_name in &dep_names {
        let dep = &config.dependencies[*dep_name];
        let dep_env = manifest::resolve_environment(&dep.env_file, &dep.environment, workload_dir)?;
        dep_environments.insert((*dep_name).clone(), dep_env);
    }

    // 7. Hash all content
    let handle = progress.create("Hashing content...", 0);
    let mut hashes = hash::hash_directory(&staging.root, "measured-data")?;
    let image_hashes = hash::hash_directory(&staging.root, "images")?;
    hashes.extend(image_hashes);
    handle.finish();

    // 7b. Extract per-service image IDs (immutable identity for `podman run`).
    let handle = progress.create("Extracting image IDs...", 0);
    let mut images = std::collections::BTreeMap::new();
    images.insert(name.clone(), build_image_meta(&staging, &tar_name)?);
    for dep_name in &dep_names {
        let dep_tar = archive::image_tar_name(dep_name);
        images.insert((*dep_name).clone(), build_image_meta(&staging, &dep_tar)?);
    }
    handle.finish();

    // 8. Generate manifest
    let handle = progress.create("Generating manifest.json...", 0);
    // unmeasured-data: declared paths are committed to the manifest (and thus
    // PCR23) but never bundled. Trailing-slash directories must exist and
    // expand to member files; exact files can be absent at build time.
    let unmeasured_data = manifest::normalize_unmeasured_data(
        config.unmeasured_data_paths(),
        &data_roots.unmeasured,
    )?;
    let unmeasured_env_files =
        manifest::resolve_unmeasured_env_allowlists(&config, &data_roots.unmeasured)?;
    let m = manifest::build_manifest(
        &config,
        &opts.publisher,
        &resolved_image,
        environment,
        dep_environments,
        hashes,
        unmeasured_data,
        unmeasured_env_files,
        images,
    )?;
    let manifest_json = manifest::serialize_canonical_json(&m)?;
    staging.write_manifest(&manifest_json)?;
    handle.finish();

    // 9. Create archive
    let total_bytes = archive::dir_size(&staging.root);
    let handle = progress.create(
        &format!(
            "Writing {name}-{version}.atawl ({image_count} image{}, {measured_file_count} measured file{})...",
            if image_count != 1 { "s" } else { "" },
            if measured_file_count != 1 { "s" } else { "" },
        ),
        total_bytes,
    );
    let archive_path = archive::create_archive(
        &staging.root,
        &name,
        &version,
        output_dir,
        handle.as_ref(),
        opts.compression,
    )?;
    handle.finish();

    // 10. Hash archive
    let archive_hash = hash::hash_file(&archive_path)?;

    Ok(BuildResult {
        archive_path,
        archive_hash,
        name,
        version,
        image_count,
        measured_file_count,
    })
}

/// Read the image-id from a staged image tar and bundle it with the
/// archive-relative path the manifest will reference.
fn build_image_meta(staging: &StagingDir, tar_name: &str) -> Result<ManifestImage, WorkloadError> {
    let path = staging.image_tar_path(tar_name);
    let image_id = image_meta::read_image_id(&path)?;
    Ok(ManifestImage {
        archive: format!("images/{tar_name}"),
        image_id,
    })
}

async fn resolve_engine(opts: &BuildOptions) -> Result<ContainerEngine, WorkloadError> {
    match opts.engine {
        Some(e) => Ok(e),
        None => ContainerEngine::detect().await,
    }
}
