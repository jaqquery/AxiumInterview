use byteorder::{LittleEndian, ReadBytesExt};
use clap::Parser;
use rusqlite::{params, Connection};
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::time::Instant;

#[derive(Parser, Debug)]
struct Args {
    #[arg(short, long)]
    input: String,
    #[arg(short, long)]
    db: String,
    /// Enable detailed error logging to stderr
    #[arg(short, long, default_value_t = false)]
    verbose: bool,
}

#[derive(Debug)]
enum ParseError {
    BadChecksum(u8, u8),
    BadMagic(u32),
    BadVersion(u8),
    InvalidSensor(u16),
    InvalidValue(f32),
}

struct Packet {
    timestamp: u64,
    sensor_id: u16,
    value: f32,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let start_time = Instant::now();

    let mut processed = 0;
    let (mut skip_magic, mut skip_version, mut skip_checksum, mut skip_sensor, mut skip_value) = (0, 0, 0, 0, 0);

    let mut conn = Connection::open(&args.db)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         CREATE TABLE IF NOT EXISTS telemetry (
            id INTEGER PRIMARY KEY,
            timestamp INTEGER NOT NULL,
            sensor_id INTEGER NOT NULL,
            value REAL NOT NULL,
            received_at DATETIME DEFAULT CURRENT_TIMESTAMP
         );"
    )?;

    let file = File::open(&args.input)?;
    let mut reader = BufReader::with_capacity(1024 * 1024, file);
    let mut buffer = [0u8; 20];

    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO telemetry (timestamp, sensor_id, value) VALUES (?1, ?2, ?3)"
        )?;

        loop {
            match reader.read_exact(&mut buffer) {
                Ok(_) => {
                    match parse_and_validate(&buffer) {
                        Ok(p) => {
                            stmt.execute(params![p.timestamp, p.sensor_id, p.value])?;
                            processed += 1;
                        }
                        Err(e) => {
                            // Only log if verbose is on to maintain max performance
                            if args.verbose {
                                match e {
                                    ParseError::BadChecksum(exp, got) => eprintln!("[Error] Checksum mismatch: expected 0x{:02X}, got 0x{:02X}", exp, got),
                                    ParseError::BadMagic(m) => eprintln!("[Error] Invalid magic: 0x{:08X}", m),
                                    ParseError::BadVersion(v) => eprintln!("[Error] Unsupported version: {}", v),
                                    ParseError::InvalidSensor(s) => eprintln!("[Error] Sensor ID out of range: {}", s),
                                    ParseError::InvalidValue(v) => eprintln!("[Error] Value out of range: {}", v),
                                }
                            }
                            // Always increment counters
                            match e {
                                ParseError::BadChecksum(_, _) => skip_checksum += 1,
                                ParseError::BadMagic(_) => skip_magic += 1,
                                ParseError::BadVersion(_) => skip_version += 1,
                                ParseError::InvalidSensor(_) => skip_sensor += 1,
                                ParseError::InvalidValue(_) => skip_value += 1,
                            }
                        }
                    }
                }
                Err(ref e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    let total_size = std::fs::metadata(&args.input)?.len();
                    let trailing = total_size % 20;
                    if trailing > 0 && args.verbose {
                        eprintln!("[Warning] Truncated file: ignored {} trailing bytes.", trailing);
                    }
                    break;
                }
                Err(e) => return Err(Box::new(e)),
            }
        }
    }
    tx.commit()?;

    let duration = start_time.elapsed();
    let total_secs = duration.as_secs_f64();
    let rate = if total_secs > 0.0 { processed as f64 / total_secs } else { 0.0 };

    println!("# Output:");
    println!("# Processed: {processed} packets");
    println!("# Skipped (bad magic): {skip_magic}");
    println!("# Skipped (bad version): {skip_version}");
    println!("# Skipped (bad checksum): {skip_checksum}");
    println!("# Skipped (invalid sensor): {skip_sensor}");
    println!("# Skipped (invalid value): {skip_value}");
    println!("# Total time: {total_secs:.1}s");
    println!("# Rate: {rate:.0} packets/sec");

    Ok(())
}

fn parse_and_validate(raw: &[u8; 20]) -> Result<Packet, ParseError> {
    let expected_checksum = raw[19];
    let actual_checksum = raw[0..19].iter().fold(0u8, |acc, &b| acc ^ b);
    if actual_checksum != expected_checksum { 
        return Err(ParseError::BadChecksum(expected_checksum, actual_checksum)); 
    }

    let mut cursor = io::Cursor::new(raw);
    let magic = cursor.read_u32::<LittleEndian>().unwrap();
    if magic != 0xDEADBEEF { return Err(ParseError::BadMagic(magic)); }

    let version = cursor.read_u8().unwrap();
    if version != 0x01 { return Err(ParseError::BadVersion(version)); }

    let timestamp = cursor.read_u64::<LittleEndian>().unwrap();
    let sensor_id = cursor.read_u16::<LittleEndian>().unwrap();
    if !(1..=1000).contains(&sensor_id) { return Err(ParseError::InvalidSensor(sensor_id)); }

    let value = cursor.read_f32::<LittleEndian>().unwrap();
    if !(-100.0..=100.0).contains(&value) { return Err(ParseError::InvalidValue(value)); }

    Ok(Packet { timestamp, sensor_id, value })
}


//Unit Test
#[cfg(test)]
mod tests {
    use super::*;

    // Helper to create a valid 20-byte buffer
    fn create_packet(magic: u32, version: u8, sensor: u16, value: f32) -> [u8; 20] {
        let mut buf = [0u8; 20];
        let mut cursor = std::io::Cursor::new(&mut buf[..]);
        use byteorder::{WriteBytesExt, LittleEndian};

        cursor.write_u32::<LittleEndian>(magic).unwrap();
        cursor.write_u8(version).unwrap();
        cursor.write_u64::<LittleEndian>(1625097600).unwrap(); // Dummy timestamp
        cursor.write_u16::<LittleEndian>(sensor).unwrap();
        cursor.write_f32::<LittleEndian>(value).unwrap();
        
        // Calculate and set checksum
        let checksum = buf[0..19].iter().fold(0u8, |acc, &b| acc ^ b);
        buf[19] = checksum;
        buf
    }

    #[test]
    fn test_valid_packet() {
        let data = create_packet(0xDEADBEEF, 0x01, 500, 25.5);
        let result = parse_and_validate(&data);
        assert!(result.is_ok());
        let p = result.unwrap();
        assert_eq!(p.sensor_id, 500);
        assert_eq!(p.value, 25.5);
    }

    #[test]
    fn test_invalid_magic() {
        let data = create_packet(0xBAADF00D, 0x01, 500, 25.5);
        let result = parse_and_validate(&data);
        match result {
            Err(ParseError::BadMagic(m)) => assert_eq!(m, 0xBAADF00D),
            _ => panic!("Should have failed with BadMagic"),
        }
    }

    #[test]
    fn test_checksum_mismatch() {
        let mut data = create_packet(0xDEADBEEF, 0x01, 500, 25.5);
        data[0] ^= 0xFF; // Flip bits to break checksum without updating index 19
        let result = parse_and_validate(&data);
        assert!(matches!(result, Err(ParseError::BadChecksum(_, _))));
    }

    #[test]
    fn test_sensor_out_of_range() {
        let data = create_packet(0xDEADBEEF, 0x01, 2000, 25.5); // Max is 1000
        let result = parse_and_validate(&data);
        assert!(matches!(result, Err(ParseError::InvalidSensor(2000))));
    }

    #[test]
    fn test_value_out_of_range() {
        let data = create_packet(0xDEADBEEF, 0x01, 500, 150.0); // Range is -100 to 100
        let result = parse_and_validate(&data);
        assert!(matches!(result, Err(ParseError::InvalidValue(_))));
    }
}