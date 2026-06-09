use std::num::ParseIntError;

/// Parse a hexadecimal string to a vector of bytes.
/// Trims whitespace and removes `:` characters.
pub fn hex_str_to_bytes(digest: &str) -> Result<Vec<u8>, ParseIntError> {
    let cleaned: String = digest.trim().chars().filter(|ch| *ch != ':').collect();
    (0..cleaned.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16))
        .collect()
}

#[derive(Debug)]
pub enum FieldCreateError {
    NotOddError,
    BaseLessThanEightError,
}

pub struct FieldSizes {
    width: u32,
    height: u32,
}
impl FieldSizes {
    /// Create a new output field of arbitrary size.
    /// Dimensions must be odd.
    pub fn new(width: u32, height: u32) -> Result<Self, FieldCreateError> {
        if width.is_multiple_of(2) || height.is_multiple_of(2) {
            return Err(FieldCreateError::NotOddError);
        }
        Ok(Self { width, height })
    }
    /// Create a new output field of the default 1:2 aspect ratio.
    pub fn from_base(base: u32) -> Result<Self, FieldCreateError> {
        if base < 8 {
            return Err(FieldCreateError::BaseLessThanEightError);
        }
        Ok(Self {
            width: base * 2 + 1,
            height: base + 1,
        })
    }
}
impl Default for FieldSizes {
    /// Default output size from OpenSSH C implementation
    fn default() -> Self {
        Self {
            width: 17,
            height: 9,
        }
    }
}

pub struct Border<'a> {
    algorithm_name: &'a str,
    sshkey_type: &'a str,
    sshkey_size: u32,
}
impl<'a> Border<'a> {
    pub fn new(algorithm_name: &'a str, sshkey_type: &'a str, sshkey_size: u32) -> Self {
        Self {
            algorithm_name,
            sshkey_type,
            sshkey_size,
        }
    }
}

/// The "drunken bishop" algorithm, ported from OpenSSH's C implementation.
pub fn fingerprint_randomart(
    digest_raw: &[u8],
    fields: FieldSizes,
    border: Option<Border>,
) -> String {
    const AUGMENTATION_STRING: &str = " .o+=*BOX@%&#/^SE";
    const CHAR_MAX_SIZE: u32 = 4;
    let mut output_string =
        String::with_capacity((fields.width * fields.height * CHAR_MAX_SIZE) as usize);

    // Bishop initially centered
    let mut x = fields.width / 2;
    let mut y = fields.height / 2;

    // Initialize field with zeros
    let mut field = vec![vec![0usize; fields.width as usize]; fields.height as usize];

    for byte in digest_raw {
        let mut input = *byte;
        for _ in 0..4 {
            let dx: i32 = if input & 0x1 != 0 { 1 } else { -1 };
            let dy: i32 = if input & 0x2 != 0 { 1 } else { -1 };
            x = x.saturating_add_signed(dx).min(fields.width - 1);
            y = y.saturating_add_signed(dy).min(fields.height - 1);
            if field[y as usize][x as usize] < AUGMENTATION_STRING.len() - 2 {
                field[y as usize][x as usize] += 1;
            }
            input >>= 2;
        }
    }

    // Start and end characters
    field[(fields.height / 2) as usize][(fields.width / 2) as usize] =
        AUGMENTATION_STRING.len() - 2;
    field[y as usize][x as usize] = AUGMENTATION_STRING.len() - 1;

    let border = match border {
        Some(border) => border,
        None => {
            return field
                .iter()
                .map(|row| {
                    format!(
                        "{}\n",
                        row.iter()
                            .map(|us| {
                                AUGMENTATION_STRING.chars().nth(*us).unwrap_or_else(|| {
                                    panic!("out of bounds of augmentation string (index={})", us)
                                })
                            })
                            .collect::<String>()
                    )
                })
                .collect();
        }
    };

    let top_line = create_title_line(&border, &fields, TitlePosition::Top);
    let bottom_line = create_title_line(&border, &fields, TitlePosition::Bottom);
    output_string.push_str(&top_line);
    // Assemble content
    for row in field.iter() {
        let line: String = row
            .iter()
            .map(|us| {
                AUGMENTATION_STRING.chars().nth(*us).unwrap_or_else(|| {
                    panic!("out of bounds of augmentation string (index={})", us)
                })
            })
            .collect();

        output_string.push_str(&format!("|{}|\n", line));
    }
    output_string.push_str(&bottom_line);
    output_string
}

enum TitlePosition {
    Top,
    Bottom,
}
fn create_title_line(border: &Border, fields: &FieldSizes, position: TitlePosition) -> String {
    let text: String = match position {
        TitlePosition::Top => {
            let type_empty = border.sshkey_type.is_empty();
            let num_length = (border.sshkey_size.ilog10() + 1) as usize;
            // Only use type and size if they both fit with space (1), +'s (2), and [] (2)
            if !type_empty && num_length + border.sshkey_type.len() + 5 < fields.width as usize {
                format!("[{} {}]", border.sshkey_type, border.sshkey_size)
            } else {
                // Try to use type only if that fits
                if border.sshkey_type.len() + 4 < fields.width as usize {
                    format!("[{}]", border.sshkey_type)
                } else {
                    // If type doesn't fit, don't add a title at all
                    String::new()
                }
            }
        }
        TitlePosition::Bottom => {
            // Make sure algorithm name fits and isn't empty
            if border.algorithm_name.is_empty()
                || border.algorithm_name.len() + 4 > fields.width as usize
            {
                String::new()
            } else {
                format!("[{}]", border.algorithm_name)
            }
        }
    };
    let lead_count = (fields.width as usize - text.len()) / 2;
    let follow_count = fields.width as usize - lead_count - text.len();
    format!(
        "+{}{}{}+\n",
        "-".repeat(lead_count),
        text,
        "-".repeat(follow_count)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_rsa_digest() {
        let digest = "16:27:ac:a5:76:28:2d:36:63:1b:56:4d:eb:df:a6:48";
        let bytes = hex_str_to_bytes(digest).expect("failed to parse digest hex");
        let fields = FieldSizes::from_base(8).unwrap();
        let border = Some(Border::new("", "RSA", 2048));
        let output = fingerprint_randomart(&bytes, fields, border);
        let target = "+---[RSA 2048]----+
|        .        |
|       + .       |
|      . B .      |
|     o * +       |
|    X * S        |
|   + O o . .     |
|    .   E . o    |
|       . . o     |
|        . .      |
+-----------------+
";
        println!("{}", output);
        println!("{}", target);
        assert_eq!(output, target);
    }

    #[test]
    fn no_border() {
        let digest = "16:27:ac:a5:76:28:2d:36:63:1b:56:4d:eb:df:a6:48";
        let bytes = hex_str_to_bytes(digest).expect("failed to parse digest hex");
        let fields = FieldSizes::from_base(8).unwrap();
        let border = None;
        let output = fingerprint_randomart(&bytes, fields, border);
        let target = "        .        
       + .       
      . B .      
     o * +       
    X * S        
   + O o . .     
    .   E . o    
       . . o     
        . .      \n";
        println!("{}", output);
        println!("{}", target);
        assert_eq!(output, target);
    }

    #[test]
    fn parse_digest_colons() {
        let digest = "16:27:ac:a5:76:28:2d:36:63:1b:56:4d:eb:df:a6:48";
        let bytes = hex_str_to_bytes(digest).expect("failed to parse digest hex");
        let target = [
            22, 39, 172, 165, 118, 40, 45, 54, 99, 27, 86, 77, 235, 223, 166, 72,
        ];
        assert_eq!(bytes, target);
    }

    #[test]
    fn parse_digest_no_colons() {
        let digest = "   1627aca576282d36631b564debdfa648\n";
        let bytes = hex_str_to_bytes(digest).expect("failed to parse digest hex");
        let target = [
            22, 39, 172, 165, 118, 40, 45, 54, 99, 27, 86, 77, 235, 223, 166, 72,
        ];
        assert_eq!(bytes, target);
    }

    #[test]
    fn parse_digest_invalid() {
        let digest = "16:27:a/:a5:76:28:2d:36:63:*b:56:4d:eb:df:a6:48";
        let bytes = hex_str_to_bytes(digest);
        assert!(bytes.is_err());
    }

    #[test]
    fn empty_bytes() {
        let bytes = [];
        let fields = FieldSizes::from_base(8).unwrap();
        let border = Some(Border::new("", "RSA", 2048));
        let output = fingerprint_randomart(&bytes, fields, border);
        let target = "+---[RSA 2048]----+
|                 |
|                 |
|                 |
|                 |
|        E        |
|                 |
|                 |
|                 |
|                 |
+-----------------+\n";
        assert_eq!(output, target);
    }
}
