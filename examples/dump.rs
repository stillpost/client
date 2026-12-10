fn main() {
    let payload = "stillpost://pair?host=stillpost.dev&code=ABCD1234";
    std::fs::write(
        "/tmp/qrtest/core-qr.png",
        stillpost_client::qr::png(payload, 480).unwrap(),
    )
    .unwrap();
    std::fs::write(
        "/tmp/qrtest/core-qr.svg",
        stillpost_client::qr::svg(payload).unwrap(),
    )
    .unwrap();
}
