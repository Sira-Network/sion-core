use crate::errors::CivicTypeError;
use serde::{Deserialize, Serialize};

const BASE32_ALPHABET: &[u8; 32] = b"0123456789bcdefghjkmnpqrstuvwxyz";
const EARTH_RADIUS_METERS: f64 = 6_371_008.8;

/// WGS84 geographic coordinate in decimal degrees.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct GeoCoord {
    pub lat: f64,
    pub lon: f64,
}

impl GeoCoord {
    pub fn new(lat: f64, lon: f64) -> Result<Self, CivicTypeError> {
        if !lat.is_finite()
            || !lon.is_finite()
            || !(-90.0..=90.0).contains(&lat)
            || !(-180.0..=180.0).contains(&lon)
        {
            return Err(CivicTypeError::InvalidCoordinates {
                lat_microdeg: (lat * 1_000_000.0) as i64,
                lon_microdeg: (lon * 1_000_000.0) as i64,
            });
        }
        Ok(Self { lat, lon })
    }
}

/// Decoded latitude/longitude bounding box of a Geohash cell.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct GeoBoundingBox {
    pub lat_min: f64,
    pub lat_max: f64,
    pub lon_min: f64,
    pub lon_max: f64,
}

impl GeoBoundingBox {
    #[inline]
    pub fn center(&self) -> GeoCoord {
        GeoCoord {
            lat: (self.lat_min + self.lat_max) * 0.5,
            lon: (self.lon_min + self.lon_max) * 0.5,
        }
    }

    #[inline]
    pub fn lat_span(&self) -> f64 {
        self.lat_max - self.lat_min
    }

    #[inline]
    pub fn lon_span(&self) -> f64 {
        self.lon_max - self.lon_min
    }
}

#[inline]
fn base32_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'b'..=b'h' => Some(byte - b'b' + 10),
        b'j'..=b'k' => Some(byte - b'j' + 17),
        b'm'..=b'n' => Some(byte - b'm' + 19),
        b'p'..=b'z' => Some(byte - b'p' + 21),
        _ => None,
    }
}

/// Validates a lowercase Base32 geohash string of length `1..=12`.
pub fn validate_geohash(hash: &str) -> Result<(), CivicTypeError> {
    if hash.is_empty() || hash.len() > 12 {
        return Err(CivicTypeError::InvalidGeohash(hash.to_string()));
    }
    if !hash.bytes().all(|b| base32_value(b).is_some()) {
        return Err(CivicTypeError::InvalidGeohash(hash.to_string()));
    }
    Ok(())
}

/// Encodes `(lat, lon)` into a lowercase Base32 geohash of `precision` (`1..=12`).
///
/// Precision reference at Equator / India latitudes:
/// - `5`: ~4.9 km x 4.9 km (Ward / Swarm Cache Shard affinity)
/// - `6`: ~1.2 km x 0.6 km (Neighborhood Ad targeting)
/// - `7`: ~153 m x 153 m (Ground-level street issue & BLE PoP cell)
pub fn encode_geohash(lat: f64, lon: f64, precision: usize) -> Result<String, CivicTypeError> {
    let coord = GeoCoord::new(lat, lon)?;
    if precision == 0 || precision > 12 {
        return Err(CivicTypeError::InvalidGeohash(format!("precision={precision}")));
    }

    let mut lat_min = -90.0_f64;
    let mut lat_max = 90.0_f64;
    let mut lon_min = -180.0_f64;
    let mut lon_max = 180.0_f64;

    let mut is_lon = true;
    let mut bit_count = 0_u8;
    let mut idx = 0_usize;
    let mut out = String::with_capacity(precision);

    while out.len() < precision {
        if is_lon {
            let mid = (lon_min + lon_max) * 0.5;
            if coord.lon >= mid {
                idx = (idx << 1) | 1;
                lon_min = mid;
            } else {
                idx <<= 1;
                lon_max = mid;
            }
        } else {
            let mid = (lat_min + lat_max) * 0.5;
            if coord.lat >= mid {
                idx = (idx << 1) | 1;
                lat_min = mid;
            } else {
                idx <<= 1;
                lat_max = mid;
            }
        }
        is_lon = !is_lon;
        bit_count += 1;
        if bit_count == 5 {
            out.push(BASE32_ALPHABET[idx] as char);
            bit_count = 0;
            idx = 0;
        }
    }

    Ok(out)
}

/// Decodes a Base32 geohash into its exact WGS84 bounding box.
pub fn decode_geohash_bbox(hash: &str) -> Result<GeoBoundingBox, CivicTypeError> {
    let normalized = hash.to_ascii_lowercase();
    validate_geohash(&normalized)?;

    let mut lat_min = -90.0_f64;
    let mut lat_max = 90.0_f64;
    let mut lon_min = -180.0_f64;
    let mut lon_max = 180.0_f64;
    let mut is_lon = true;

    for b in normalized.bytes() {
        let val = base32_value(b).ok_or_else(|| CivicTypeError::InvalidGeohash(hash.to_string()))?;
        for shift in (0..5).rev() {
            let bit = (val >> shift) & 1;
            if is_lon {
                let mid = (lon_min + lon_max) * 0.5;
                if bit == 1 {
                    lon_min = mid;
                } else {
                    lon_max = mid;
                }
            } else {
                let mid = (lat_min + lat_max) * 0.5;
                if bit == 1 {
                    lat_min = mid;
                } else {
                    lat_max = mid;
                }
            }
            is_lon = !is_lon;
        }
    }

    Ok(GeoBoundingBox {
        lat_min,
        lat_max,
        lon_min,
        lon_max,
    })
}

/// Decodes a geohash into its center WGS84 coordinate.
pub fn decode_geohash_center(hash: &str) -> Result<GeoCoord, CivicTypeError> {
    Ok(decode_geohash_bbox(hash)?.center())
}

/// Computes the 9-cell neighborhood ring (`[Center, N, NE, E, SE, S, SW, W, NW]`)
/// at the exact same precision as `hash`.
///
/// Used by the V2 deduplication engine (`crates/civic-dedup-media`) so two citizens
/// photographing the same pothole on opposite sides of a 153m `geohash_7` cell boundary
/// still discover and co-sign the single canonical `kind: 30880` ticket.
pub fn nine_cell_neighborhood(hash: &str) -> Result<[String; 9], CivicTypeError> {
    let normalized = hash.to_ascii_lowercase();
    let bbox = decode_geohash_bbox(&normalized)?;
    let center = bbox.center();
    let dlat = bbox.lat_span();
    let dlon = bbox.lon_span();
    let prec = normalized.len();

    const OFFSETS: [(f64, f64); 9] = [
        (0.0, 0.0),   // Center
        (1.0, 0.0),   // N
        (1.0, 1.0),   // NE
        (0.0, 1.0),   // E
        (-1.0, 1.0),  // SE
        (-1.0, 0.0),  // S
        (-1.0, -1.0), // SW
        (0.0, -1.0),  // W
        (1.0, -1.0),  // NW
    ];

    let mut out: [String; 9] = Default::default();
    for (i, (dy, dx)) in OFFSETS.iter().enumerate() {
        let nlat = (center.lat + dy * dlat).clamp(-89.999_999, 89.999_999);
        let mut nlon = (center.lon + dx * dlon + 180.0).rem_euclid(360.0) - 180.0;
        if nlon == 180.0 {
            nlon = -180.0;
        }
        out[i] = encode_geohash(nlat, nlon, prec)?;
    }

    Ok(out)
}

/// Computes great-circle Haversine distance in meters between two WGS84 points.
///
/// Used to enforce:
/// - `<= 200 m` BLE Proof-of-Presence (`PoP`) corroboration radius
/// - `<= 500 m` Neighbor Verification Veto quorum radius
pub fn haversine_meters(a: GeoCoord, b: GeoCoord) -> f64 {
    let dlat = (b.lat - a.lat).to_radians();
    let dlon = (b.lon - a.lon).to_radians();
    let lat1 = a.lat.to_radians();
    let lat2 = b.lat.to_radians();

    let sin_dlat = (dlat * 0.5).sin();
    let sin_dlon = (dlon * 0.5).sin();
    let h = sin_dlat * sin_dlat + lat1.cos() * lat2.cos() * sin_dlon * sin_dlon;
    2.0 * EARTH_RADIUS_METERS * h.sqrt().min(1.0).asin()
}

/// Returns a deterministic ~`1 km x 1 km` spatial bucket ID (`GRID1K:<lat_idx>:<lon_idx>`)
/// used to trigger a Spatial Escalation Cascade when `>= 5` distinct issues of the
/// same statutory category remain unresolved inside `1 km^2`.
pub fn spatial_cascade_grid_id(coord: GeoCoord) -> String {
    // 1 km in latitude is ~0.0089932 degrees; longitude scaled by cos(lat).
    const KM_PER_DEG_LAT: f64 = 111.195;
    let lat_idx = (coord.lat * KM_PER_DEG_LAT).floor() as i64;
    let cos_lat = coord.lat.to_radians().cos().abs().max(0.01);
    let lon_idx = (coord.lon * KM_PER_DEG_LAT * cos_lat).floor() as i64;
    format!("GRID1K:{lat_idx}:{lon_idx}")
}
