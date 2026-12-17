//! Axum handlers and router for all 11 `/baby-container/*` Portal socket endpoints.

use std::future::Future;
use std::sync::Arc;

use axum::{
    extract::{
        rejection::{BytesRejection, JsonRejection, QueryRejection},
        DefaultBodyLimit, Query, State,
    },
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use bytes::Bytes;

use crate::baby::registry::{BabyCaller, BabyOpError, BabyRegistry, ReplaceOutcome};
use crate::baby::wire::{
    BabyImageListQuery, BabyImageRemoveRequest, BabyImageUploadQuery, BabyInstanceRequest,
    BabyLogsQuery, BabyReplaceAllQuery, BabyReplaceQuery, CreateBabyRequest, WorkloadErrorResponse,
};

/// 3 MiB cap for standard JSON control endpoints (matches Portal `MAX_WORKLOAD_SOCKET_BODY_BYTES`).
pub const MAX_BABY_CONTROL_BODY_BYTES: usize = 3 * 1024 * 1024;

/// Per-service router state bound when a service's Portal Unix listener is constructed.
#[derive(Clone)]
pub struct BabyServiceState {
    pub registry: Arc<BabyRegistry>,
    pub service_name: String,
    pub allow_baby_container: bool,
    pub native_process_mode: bool,
}

impl BabyServiceState {
    pub fn caller(&self) -> BabyCaller {
        BabyCaller {
            service_name: self.service_name.clone(),
            allow_baby_container: self.allow_baby_container,
            native_process_mode: self.native_process_mode,
        }
    }
}

/// Mount all 11 `/baby-container/*` Portal socket endpoints onto an `axum::Router`.
///
/// Designed to be passed into `crate::portal::router(api_state, Some(baby::routes(baby_state)))`.
pub fn routes(state: BabyServiceState) -> Router {
    let max_upload_bytes = state.registry.max_image_upload_bytes();

    let control_routes = Router::new()
        .route("/baby-container/image/list", get(baby_image_list))
        .route("/baby-container/image/remove", post(baby_image_remove))
        .route("/baby-container/create", post(baby_create))
        .route("/baby-container/start", post(baby_start))
        .route("/baby-container/stop", post(baby_stop))
        .route("/baby-container/remove", post(baby_remove))
        .route("/baby-container/list", get(baby_list))
        .route("/baby-container/logs", get(baby_logs))
        .layer(DefaultBodyLimit::max(MAX_BABY_CONTROL_BODY_BYTES));

    let upload_routes = Router::new()
        .route("/baby-container/image/upload", post(baby_image_upload))
        .route("/baby-container/replace", post(baby_replace))
        .route("/baby-container/replace-all", post(baby_replace_all))
        .layer(DefaultBodyLimit::max(max_upload_bytes));

    control_routes.merge(upload_routes).with_state(state)
}

fn workload_error(status: StatusCode, error: impl Into<String>) -> Response {
    (
        status,
        Json(WorkloadErrorResponse {
            error: error.into(),
        }),
    )
        .into_response()
}

fn json_rejection_error(err: JsonRejection) -> Response {
    let status = if err.status() == StatusCode::PAYLOAD_TOO_LARGE {
        StatusCode::PAYLOAD_TOO_LARGE
    } else {
        StatusCode::BAD_REQUEST
    };
    workload_error(status, err.body_text())
}

fn query_rejection_error(err: QueryRejection) -> Response {
    workload_error(StatusCode::BAD_REQUEST, err.body_text())
}

fn bytes_rejection_error(err: BytesRejection) -> Response {
    let status = if err.status() == StatusCode::PAYLOAD_TOO_LARGE {
        StatusCode::PAYLOAD_TOO_LARGE
    } else {
        StatusCode::BAD_REQUEST
    };
    workload_error(status, err.body_text())
}

fn op_error_response(err: BabyOpError) -> Response {
    match err {
        BabyOpError::Simple { status, error } => workload_error(status, error),
        BabyOpError::SingleImageConflict(body) => {
            (StatusCode::CONFLICT, Json(body)).into_response()
        }
        BabyOpError::ReplaceFailure { status, body } => (status, Json(body)).into_response(),
    }
}

/// Keep accepted lifecycle mutations and their serialization lock alive even if
/// the HTTP client disconnects mid-request.
async fn finish_baby_operation(
    operation: impl Future<Output = Response> + Send + 'static,
) -> Response {
    match tokio::spawn(operation).await {
        Ok(response) => response,
        Err(e) => workload_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("baby operation failed; recovery required: {e}"),
        ),
    }
}

async fn baby_image_upload(
    State(state): State<BabyServiceState>,
    query: Result<Query<BabyImageUploadQuery>, QueryRejection>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let Query(query) = match query {
        Ok(q) => q,
        Err(err) => return query_rejection_error(err),
    };
    let body = match body {
        Ok(b) => b,
        Err(err) => return bytes_rejection_error(err),
    };
    finish_baby_operation(async move {
        let caller = state.caller();
        match state
            .registry
            .upload_image(&caller, &query.slot, body)
            .await
        {
            Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
            Err(err) => op_error_response(err),
        }
    })
    .await
}

async fn baby_image_list(
    State(state): State<BabyServiceState>,
    query: Result<Query<BabyImageListQuery>, QueryRejection>,
) -> Response {
    let Query(query) = match query {
        Ok(q) => q,
        Err(err) => return query_rejection_error(err),
    };
    let caller = state.caller();
    match state
        .registry
        .list_images(&caller, query.slot.as_deref())
        .await
    {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err) => op_error_response(err),
    }
}

async fn baby_image_remove(
    State(state): State<BabyServiceState>,
    body: Result<Json<BabyImageRemoveRequest>, JsonRejection>,
) -> Response {
    let Json(req) = match body {
        Ok(r) => r,
        Err(err) => return json_rejection_error(err),
    };
    finish_baby_operation(async move {
        let caller = state.caller();
        match state.registry.remove_image(&caller, req).await {
            Ok(()) => StatusCode::NO_CONTENT.into_response(),
            Err(err) => op_error_response(err),
        }
    })
    .await
}

async fn baby_create(
    State(state): State<BabyServiceState>,
    body: Result<Json<CreateBabyRequest>, JsonRejection>,
) -> Response {
    let Json(req) = match body {
        Ok(r) => r,
        Err(err) => return json_rejection_error(err),
    };
    finish_baby_operation(async move {
        let caller = state.caller();
        match state.registry.create_instance(&caller, req).await {
            Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
            Err(err) => op_error_response(err),
        }
    })
    .await
}

async fn baby_start(
    State(state): State<BabyServiceState>,
    body: Result<Json<BabyInstanceRequest>, JsonRejection>,
) -> Response {
    let Json(req) = match body {
        Ok(r) => r,
        Err(err) => return json_rejection_error(err),
    };
    finish_baby_operation(async move {
        let caller = state.caller();
        match state.registry.start_instance(&caller, req).await {
            Ok(()) => StatusCode::NO_CONTENT.into_response(),
            Err(err) => op_error_response(err),
        }
    })
    .await
}

async fn baby_stop(
    State(state): State<BabyServiceState>,
    body: Result<Json<BabyInstanceRequest>, JsonRejection>,
) -> Response {
    let Json(req) = match body {
        Ok(r) => r,
        Err(err) => return json_rejection_error(err),
    };
    finish_baby_operation(async move {
        let caller = state.caller();
        match state.registry.stop_instance(&caller, req).await {
            Ok(()) => StatusCode::NO_CONTENT.into_response(),
            Err(err) => op_error_response(err),
        }
    })
    .await
}

async fn baby_remove(
    State(state): State<BabyServiceState>,
    body: Result<Json<BabyInstanceRequest>, JsonRejection>,
) -> Response {
    let Json(req) = match body {
        Ok(r) => r,
        Err(err) => return json_rejection_error(err),
    };
    finish_baby_operation(async move {
        let caller = state.caller();
        match state.registry.remove_instance(&caller, req).await {
            Ok(()) => StatusCode::NO_CONTENT.into_response(),
            Err(err) => op_error_response(err),
        }
    })
    .await
}

async fn baby_list(State(state): State<BabyServiceState>) -> Response {
    let caller = state.caller();
    match state.registry.list_all(&caller).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err) => op_error_response(err),
    }
}

async fn baby_logs(
    State(state): State<BabyServiceState>,
    query: Result<Query<BabyLogsQuery>, QueryRejection>,
) -> Response {
    let Query(query) = match query {
        Ok(q) => q,
        Err(err) => return query_rejection_error(err),
    };
    let caller = state.caller();
    match state
        .registry
        .read_logs(&caller, &query.instance_id, query.max_bytes)
        .await
    {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err) => op_error_response(err),
    }
}

async fn baby_replace(
    State(state): State<BabyServiceState>,
    query: Result<Query<BabyReplaceQuery>, QueryRejection>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let Query(query) = match query {
        Ok(q) => q,
        Err(err) => return query_rejection_error(err),
    };
    let body = match body {
        Ok(b) => b,
        Err(err) => return bytes_rejection_error(err),
    };
    finish_baby_operation(async move {
        let caller = state.caller();
        match state
            .registry
            .replace_instances(&caller, query.slot, Some(query.instance_id), body)
            .await
        {
            Ok(ReplaceOutcome::Single(resp)) => (StatusCode::OK, Json(resp)).into_response(),
            Ok(ReplaceOutcome::All(resp)) => (StatusCode::OK, Json(resp)).into_response(),
            Err(err) => op_error_response(err),
        }
    })
    .await
}

async fn baby_replace_all(
    State(state): State<BabyServiceState>,
    query: Result<Query<BabyReplaceAllQuery>, QueryRejection>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let Query(query) = match query {
        Ok(q) => q,
        Err(err) => return query_rejection_error(err),
    };
    let body = match body {
        Ok(b) => b,
        Err(err) => return bytes_rejection_error(err),
    };
    finish_baby_operation(async move {
        let caller = state.caller();
        match state
            .registry
            .replace_instances(&caller, query.slot, None, body)
            .await
        {
            Ok(ReplaceOutcome::All(resp)) => (StatusCode::OK, Json(resp)).into_response(),
            Ok(ReplaceOutcome::Single(resp)) => (StatusCode::OK, Json(resp)).into_response(),
            Err(err) => op_error_response(err),
        }
    })
    .await
}
