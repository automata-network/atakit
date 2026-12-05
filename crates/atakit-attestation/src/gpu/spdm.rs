use anyhow::{ensure, Context, Result};
use std::collections::BTreeMap;

pub(super) struct Report<'a> {
    pub nonce: &'a [u8],
    pub signed: &'a [u8],
    pub signature: &'a [u8],
    pub measurements: Vec<&'a [u8]>,
    pub fields: BTreeMap<u16, (u16, &'a [u8])>,
    pub chip: &'a str,
    pub driver: &'a str,
    pub vbios: String,
    pub driver_id: String,
    pub vbios_id: String,
    pub fwid: &'a [u8],
}

fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let (head, rest) = input.split_at_checked(n).context("truncated GPU report")?;
    *input = rest;
    Ok(head)
}

fn word(input: &mut &[u8]) -> Result<u16> {
    Ok(u16::from_le_bytes(take(input, 2)?.try_into()?))
}

impl<'a> Report<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= atakit_core::gpu::MAX_REPORT,
            "oversized SPDM report"
        );
        let signed_len = bytes
            .len()
            .checked_sub(96)
            .context("missing SPDM signature")?;
        let (signed, signature) = bytes.split_at(signed_len);
        let mut input = signed;
        ensure!(
            take(&mut input, 4)? == [0x11, 0xe0, 1, 0xff],
            "invalid SPDM GET_MEASUREMENTS"
        );
        let nonce = take(&mut input, 32)?;
        ensure!(
            take(&mut input, 5)? == [0, 0x11, 0x60, 0, 0],
            "invalid SPDM MEASUREMENTS header"
        );
        let count = take(&mut input, 1)?[0];
        let size = take(&mut input, 3)?;
        let mut record = take(
            &mut input,
            u32::from_le_bytes([size[0], size[1], size[2], 0]) as usize,
        )?;
        let mut measurements = Vec::new();
        for index in 1..=count {
            ensure!(
                take(&mut record, 7)? == [index, 1, 51, 0, 1, 48, 0],
                "unsupported SPDM measurement block {index}"
            );
            measurements.push(take(&mut record, 48)?);
        }
        ensure!(
            count > 0 && record.is_empty(),
            "invalid SPDM measurement count"
        );
        take(&mut input, 32)?;
        let size = word(&mut input)?;
        let mut opaque = take(&mut input, usize::from(size))?;
        ensure!(
            input.is_empty() && take(&mut opaque, 12)? == b"NVDAOD\0\0\x02\0\0\0",
            "invalid NVIDIA opaque data"
        );
        let mut fields = BTreeMap::new();
        while !opaque.is_empty() {
            let id = word(&mut opaque)?;
            let format = word(&mut opaque)?;
            let size = word(&mut opaque)?;
            ensure!(
                fields
                    .insert(id, (format, take(&mut opaque, usize::from(size))?))
                    .is_none(),
                "duplicate NVIDIA opaque field {id}"
            );
        }
        let field = |id, format| -> Result<&'a [u8]> {
            let &(actual, data) = fields
                .get(&id)
                .with_context(|| format!("missing NVIDIA field {id}"))?;
            ensure!(actual == format, "wrong format for NVIDIA field {id}");
            Ok(data)
        };
        let text = |id, fmt| -> Result<&'a str> {
            let raw = std::str::from_utf8(field(id, fmt)?)?.trim_end_matches('\0');
            ensure!(
                !raw.is_empty()
                    && raw.len() <= 64
                    && raw.bytes().all(|c| c.is_ascii_uppercase()
                        || c.is_ascii_digit()
                        || (id == 3 && c == b'.')),
                "invalid NVIDIA reference identifier"
            );
            Ok(raw)
        };
        let chip = text(35, 0x82)?;
        let driver = text(3, 0x86)?;
        ensure!(
            driver
                .split('.')
                .all(|s| !s.is_empty() && s.bytes().all(|v| v.is_ascii_digit())),
            "invalid driver version"
        );
        let v = field(6, 0x86)?;
        ensure!(v.len() == 8 && v[5..] == [0; 3], "invalid VBIOS version");
        let vbios = format!(
            "{:02X}.{:02X}.{:02X}.{:02X}.{:02X}",
            v[3], v[2], v[1], v[0], v[4]
        );
        let vbios_id = format!(
            "NV_GPU_VBIOS_{}_{}_{}_{}",
            text(17, 0x82)?,
            text(18, 0x82)?,
            text(15, 0x82)?,
            vbios.replace('.', "")
        );
        let driver_id = format!("NV_GPU_CC_DRIVER_{chip}_{driver}");
        let fwid = field(20, 1)?;
        ensure!(fwid.len() == 48, "invalid GPU firmware ID length");
        Ok(Self {
            nonce,
            signed,
            signature,
            measurements,
            fields,
            chip,
            driver,
            vbios,
            driver_id,
            vbios_id,
            fwid,
        })
    }
}
