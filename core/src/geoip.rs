//! 离线 IP 地理/ASN 库（IPv4 段表）。
//!
//! 数据由 DB-IP Lite（CC BY 4.0，https://db-ip.com）离线转换为紧凑二进制，
//! 随 APK 的 assets 一起分发，运行期只读，不联网查询。
//!
//! 文件格式（小端）：
//! ```text
//! 0..4   magic  "NGDB"
//! 4      version = 1
//! 5      kind    1 = 国家，2 = ASN
//! 6..8   reserved
//! 8..12  count   u32
//! 之后 count 条记录，每条 12 字节：start u32, end u32, value u32
//!        国家库 value = 代码表下标；ASN 库 value = AS 号
//! 国家库末尾：code_count u16，随后 code_count 个两字节大写国家码
//! ```
//! 段表按 start 升序且互不重叠；加载时会再校验一次，坏数据只丢对应库。

use std::net::Ipv4Addr;

pub struct GeoDb {
    /// (start, end, value)，按 start 升序且互不重叠。
    ranges: Vec<(u32, u32, u32)>,
    /// 仅国家库有值；下标即记录里的 value。
    codes: Vec<String>,
    is_country: bool,
}

impl GeoDb {
    /// 国家码（两位大写）或 `AS` + 数字。
    pub fn for_code(code: &str) -> Option<GeoCode> {
        let upper = code.trim().to_ascii_uppercase();
        if upper.is_empty() {
            return None;
        }
        if upper.len() == 2 && upper.bytes().all(|b| b.is_ascii_alphanumeric()) {
            // 两位代码优先：AS 既可能是美属萨摩亚，也可能是 AS 号前缀。
            return Some(GeoCode::Country(upper));
        }
        if let Some(rest) = upper.strip_prefix("AS") {
            let number = rest.parse::<u32>().ok().filter(|&n| n > 0)?;
            return Some(GeoCode::Asn(number));
        }
        None
    }

    pub fn load(path: &str, expect_country: bool) -> Result<Self, String> {
        let bytes = std::fs::read(path).map_err(|e| format!("读取 {path} 失败：{e}"))?;
        if bytes.len() < 12 || &bytes[0..4] != b"NGDB" {
            return Err(format!("{path} 不是合法 GEOIP 库"));
        }
        if bytes[4] != 1 {
            return Err(format!("{path} 版本 {} 不受支持", bytes[4]));
        }
        let kind = bytes[5];
        if expect_country && kind != 1 {
            return Err(format!("{path} 不是国家库"));
        }
        if !expect_country && kind != 2 {
            return Err(format!("{path} 不是 ASN 库"));
        }
        let count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        let records_end = 12usize
            .checked_add(count.checked_mul(12).ok_or("段表长度溢出")?)
            .ok_or("段表长度溢出")?;
        if bytes.len() < records_end {
            return Err(format!("{path} 段表被截断"));
        }
        let mut ranges = Vec::with_capacity(count);
        for i in 0..count {
            let off = 12 + i * 12;
            let start = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
            let end = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().unwrap());
            let value = u32::from_le_bytes(bytes[off + 8..off + 12].try_into().unwrap());
            if end < start {
                return Err(format!("{path} 段 {start:#x}..{end:#x} 非法"));
            }
            if let Some((_, prev_end, _)) = ranges.last() {
                if start <= *prev_end {
                    return Err(format!("{path} 段表未排序或重叠"));
                }
            }
            ranges.push((start, end, value));
        }
        let mut codes = Vec::new();
        let is_country = kind == 1;
        if is_country {
            if bytes.len() < records_end + 2 {
                return Err(format!("{path} 缺少国家码表"));
            }
            let code_count =
                u16::from_le_bytes(bytes[records_end..records_end + 2].try_into().unwrap())
                    as usize;
            let table_end = records_end + 2 + code_count * 2;
            if bytes.len() < table_end {
                return Err(format!("{path} 国家码表被截断"));
            }
            codes.reserve(code_count);
            for i in 0..code_count {
                let off = records_end + 2 + i * 2;
                codes.push(String::from_utf8_lossy(&bytes[off..off + 2]).into_owned());
            }
            let known = ranges.iter().all(|(_, _, v)| (*v as usize) < codes.len());
            if !known {
                return Err(format!("{path} 记录的代码下标越界"));
            }
        }
        Ok(Self {
            ranges,
            codes,
            is_country,
        })
    }

    /// 命中返回 ASN 或国家码；未命中返回 None。
    pub fn lookup(&self, ip: Ipv4Addr) -> Option<GeoValue<'_>> {
        let n = u32::from(ip);
        let idx = match self.ranges.binary_search_by(|(start, _, _)| start.cmp(&n)) {
            Ok(i) => i,
            Err(0) => return None,
            Err(i) => i - 1,
        };
        let (_, end, value) = self.ranges[idx];
        if n > end {
            return None;
        }
        if self.is_country {
            Some(GeoValue::Country(self.codes.get(value as usize)?))
        } else {
            Some(GeoValue::Asn(value))
        }
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }
}

pub enum GeoCode {
    Country(String),
    Asn(u32),
}

pub enum GeoValue<'a> {
    Country(&'a str),
    Asn(u32),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_country(records: &[(u32, u32, u32)], codes: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"NGDB");
        out.push(1);
        out.push(1);
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&(records.len() as u32).to_le_bytes());
        for (s, e, v) in records {
            out.extend_from_slice(&s.to_le_bytes());
            out.extend_from_slice(&e.to_le_bytes());
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&(codes.len() as u16).to_le_bytes());
        for c in codes {
            out.extend_from_slice(c.as_bytes());
        }
        out
    }

    fn temp_file(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("namu_geo_{}_{}", std::process::id(), name));
        std::fs::write(&p, bytes).unwrap();
        p
    }

    #[test]
    fn country_db_binary_search_and_errors() {
        let bytes = build_country(
            &[(0x0100_0000, 0x01FF_FFFF, 0), (0x0800_0000, 0x08FF_FFFF, 1)],
            &["CN", "JP"],
        );
        let path = temp_file("country.bin", &bytes);
        let db = GeoDb::load(path.to_str().unwrap(), true).unwrap();
        assert!(matches!(
            db.lookup("1.2.3.4".parse().unwrap()),
            Some(GeoValue::Country("CN"))
        ));
        assert!(matches!(
            db.lookup("8.8.8.8".parse().unwrap()),
            Some(GeoValue::Country("JP"))
        ));
        assert!(db.lookup("9.9.9.9".parse().unwrap()).is_none());
        assert!(db.lookup("0.0.0.1".parse().unwrap()).is_none());
        // 未排序的数据必须拒绝，而不是给出错误结果。
        let bad = build_country(
            &[(0x0800_0000, 0x08FF_FFFF, 0), (0x0100_0000, 0x01FF_FFFF, 1)],
            &["JP", "CN"],
        );
        assert!(GeoDb::load(temp_file("bad.bin", &bad).to_str().unwrap(), true).is_err());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn asn_db_and_code_parsing() {
        let mut out = Vec::new();
        out.extend_from_slice(b"NGDB");
        out.push(1);
        out.push(2);
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&2u32.to_le_bytes());
        let records = [
            (0x0A00_0000u32, 0x0AFF_FFFFu32, 13335u32),
            (0x1E00_0000, 0x1EFF_FFFF, 15169),
        ];
        for (s, e, v) in records {
            out.extend_from_slice(&s.to_le_bytes());
            out.extend_from_slice(&e.to_le_bytes());
            out.extend_from_slice(&v.to_le_bytes());
        }
        let path = temp_file("asn.bin", &out);
        let db = GeoDb::load(path.to_str().unwrap(), false).unwrap();
        assert!(matches!(
            db.lookup("10.1.2.3".parse().unwrap()),
            Some(GeoValue::Asn(13335))
        ));
        assert!(matches!(
            GeoDb::for_code("AS13335"),
            Some(GeoCode::Asn(13335))
        ));
        assert!(matches!(GeoDb::for_code("us"), Some(GeoCode::Country(c)) if c == "US"));
        // AS 作为两位国家码（美属萨摩亚）优先于 AS 号前缀。
        assert!(matches!(GeoDb::for_code("AS"), Some(GeoCode::Country(c)) if c == "AS"));
        assert!(GeoDb::for_code("AS0").is_none());
        assert!(GeoDb::for_code("USA").is_none());
        let _ = std::fs::remove_file(path);
    }
}
