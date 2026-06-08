use randomart::{Border, FieldSizes, fingerprint_randomart, hex_str_to_bytes};

fn main() {
    let digest = "16:27:ac:a5:76:28:2d:36:63:1b:56:4d:eb:df:a6:48";
    let bytes = hex_str_to_bytes(digest).expect("failed to parse digest hex");
    let fields = FieldSizes::default();
    let border = Some(Border::new("", "RSA", 2048));
    let output = fingerprint_randomart(&bytes, fields, border);
    println!("{}", output);
}
