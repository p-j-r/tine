#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use tine_host::{
    DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_JSON_DEPTH, FrameCodec, check_json_depth,
};

fuzz_target!(|data: &[u8]| {
    let _ = check_json_depth(data, DEFAULT_MAX_JSON_DEPTH);
    let _ = check_json_depth(data, 8);

    let codec = FrameCodec::default();
    let _ = codec.decode_frame_slice(data);
    let _ = codec.decode_frame_body(data, DEFAULT_MAX_FRAME_BYTES);
    let _ = codec.read_frame(&mut Cursor::new(data));
    let _ = codec.read_chunk_frame(&mut Cursor::new(data));
});
