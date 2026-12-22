//! The SDK's Pull v1 surface is the protocol's, re-exported for SDK producers.
use bridge_sdk::pull::{
    PullAnswer, PullItem, PullServeError, PullStatus, decode_pull_reply, decode_pull_request,
    serve_once,
};

/// An SDK producer serves the shared fixture's memory request through the
/// re-exported helper; the written line is a valid correlated reply.
#[test]
fn sdk_reexport_serves_one_fixture_event() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../bridge-protocol/tests/pull-v1.json")).unwrap();
    let mut input = serde_json::to_vec(&fixture["requests"][0]).unwrap();
    let request = decode_pull_request(&input).unwrap();
    input.push(b'\n');
    let mut output = Vec::new();
    let status = serve_once(input.as_slice(), &mut output, |_| {
        PullAnswer::ok(
            vec![PullItem::new("memory.brief", "synthetic brief").unwrap()],
            "ok",
        )
    })
    .unwrap();
    assert_eq!(status, PullStatus::Ok);
    let line = output.strip_suffix(b"\n").unwrap();
    assert_eq!(decode_pull_reply(line, &request).unwrap().items.len(), 1);
    let refused = serve_once(&b"{}"[..], Vec::new(), |_| PullAnswer::empty("x"));
    assert!(matches!(refused, Err(PullServeError::InvalidRequest(_))));
}
