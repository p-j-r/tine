#![no_main]

use libfuzzer_sys::fuzz_target;

fn build_checksummed_snap(version: u16, body: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(6 + body.len() + 32);
    buf.extend_from_slice(tine_snap::MAGIC);
    buf.extend_from_slice(&version.to_be_bytes());
    buf.extend_from_slice(body);
    let digest = blake3::hash(&buf);
    buf.extend_from_slice(digest.as_bytes());
    buf
}

fuzz_target!(|data: &[u8]| {
    let _ = tine_snap::inspect(data);
    let _ = tine_snap::decode_and_migrate(data, 16);
    let _ = tine_snap::decode_latest(data);

    // Exercise inner snapshot payload decoder past the magic, version, and BLAKE3 trailer.
    let v3 = build_checksummed_snap(tine_snap::VERSION_V3, data);
    let _ = tine_snap::inspect(&v3);
    let _ = tine_snap::decode_latest(&v3);
    let _ = tine_snap::decode_and_migrate(&v3, 16);

    let v2 = build_checksummed_snap(tine_snap::VERSION_V2, data);
    let _ = tine_snap::inspect(&v2);
    let _ = tine_snap::decode_latest(&v2);
    let _ = tine_snap::decode_and_migrate(&v2, 16);

    let v1 = build_checksummed_snap(tine_snap::VERSION_V1, data);
    let _ = tine_snap::inspect(&v1);
    let _ = tine_snap::decode_and_migrate(&v1, 16);
});
