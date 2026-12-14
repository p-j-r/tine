#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use tine_host::{
    DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_JSON_DEPTH, FrameCodec, FrameLimits, WireEncoding,
    check_cbor_depth, check_json_depth, decode_cbor,
};

fuzz_target!(|data: &[u8]| {
    let _ = check_json_depth(data, DEFAULT_MAX_JSON_DEPTH);
    let _ = check_json_depth(data, 8);

    let _ = check_cbor_depth(data, DEFAULT_MAX_JSON_DEPTH);
    let _ = check_cbor_depth(data, 8);
    let _ = decode_cbor(data, DEFAULT_MAX_JSON_DEPTH);
    let _ = decode_cbor(data, 8);

    for encoding in [WireEncoding::Json, WireEncoding::Cbor] {
        let codec = FrameCodec::with_encoding(FrameLimits::default(), encoding);
        let _ = codec.decode_frame_slice(data);
        let _ = codec.decode_frame_body(data, DEFAULT_MAX_FRAME_BYTES);
        let _ = codec.read_frame(&mut Cursor::new(data));
        let _ = codec.read_chunk_frame(&mut Cursor::new(data));
        let _ = codec.read_frame_partitioned(&mut Cursor::new(data));
    }
});
