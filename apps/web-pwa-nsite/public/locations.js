/**
 * All 28 Indian States & 8 Union Territories with major Cities & Sample Wards.
 * Every geohash strictly uses the Base32 alphabet (`0123456789bcdefghjkmnpqrstuvwxyz`).
 * Travelers and reporters can select any pre-listed ward or enter any custom locality/village.
 */

const BASE32 = "0123456789bcdefghjkmnpqrstuvwxyz";

export function isValidGeohash7(gh) {
  return typeof gh === "string" && /^[0-9bcdefghjkmnpqrstuvwxyz]{7}$/.test(gh);
}

function deriveWardGeohash7(prefix5, seedText) {
  let cleanPrefix = String(prefix5 || "tdr1v").toLowerCase().replace(/[^0-9bcdefghjkmnpqrstuvwxyz]/g, "");
  while (cleanPrefix.length < 5) cleanPrefix += "t";
  cleanPrefix = cleanPrefix.slice(0, 5);
  let h = 2166136261;
  const s = String(seedText || "ward");
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  const c6 = BASE32[(h >>> 0) % 32];
  const c7 = BASE32[(h >>> 5) % 32];
  return `${cleanPrefix}${c6}${c7}`;
}

export const INDIA_LOCATIONS = [
  {
    code: "KA",
    name: "Karnataka",
    cities: [
      {
        code: "BLR",
        name: "Bengaluru",
        defaultGeohash7: "tdr1v9q",
        wards: [
          { id: "IN-KA-BLR-W148", name: "Ward 148 · Ejipura / Indiranagar", geohash7: "tdr1v9q" },
          { id: "IN-KA-BLR-W150", name: "Ward 150 · Bellandur", geohash7: "tdr1u4k" },
          { id: "IN-KA-BLR-W112", name: "Ward 112 · Domlur / MG Road", geohash7: "tdr1w2m" },
          { id: "IN-KA-BLR-W082", name: "Ward 82 · Malleswaram", geohash7: "tdr1y6n" },
        ],
      },
      {
        code: "MYS",
        name: "Mysuru",
        defaultGeohash7: "tdq6r2k",
        wards: [
          { id: "IN-KA-MYS-W024", name: "Ward 24 · Gokulam / Vontikoppal", geohash7: "tdq6r2k" },
          { id: "IN-KA-MYS-W041", name: "Ward 41 · Devaraja Mohalla", geohash7: "tdq6r3m" },
        ],
      },
      {
        code: "MNG",
        name: "Mangaluru",
        defaultGeohash7: "tdq2p8n",
        wards: [{ id: "IN-KA-MNG-W014", name: "Ward 14 · Hampankatta", geohash7: "tdq2p8n" }],
      },
    ],
  },
  {
    code: "MH",
    name: "Maharashtra",
    cities: [
      {
        code: "BOM",
        name: "Mumbai",
        defaultGeohash7: "te7u15k",
        wards: [
          { id: "IN-MH-BOM-W098", name: "H/West · Bandra West", geohash7: "te7u15k" },
          { id: "IN-MH-BOM-W072", name: "K/West · Andheri West", geohash7: "te7u52m" },
          { id: "IN-MH-BOM-W001", name: "A Ward · Colaba / Fort", geohash7: "te7sg8p" },
        ],
      },
      {
        code: "PNQ",
        name: "Pune",
        defaultGeohash7: "tek932m",
        wards: [
          { id: "IN-MH-PNQ-W014", name: "Kothrud · Ward 14", geohash7: "tek932m" },
          { id: "IN-MH-PNQ-W020", name: "Koregaon Park", geohash7: "tek965p" },
        ],
      },
      {
        code: "NAG",
        name: "Nagpur",
        defaultGeohash7: "tg45r8p",
        wards: [{ id: "IN-MH-NAG-W018", name: "Dharampeth · Ward 18", geohash7: "tg45r8p" }],
      },
    ],
  },
  {
    code: "DL",
    name: "Delhi (NCT)",
    cities: [
      {
        code: "NDL",
        name: "New Delhi / Delhi",
        defaultGeohash7: "ttnfv2n",
        wards: [
          { id: "IN-DL-NDL-W104", name: "Karol Bagh · Ward 104", geohash7: "ttnfv2n" },
          { id: "IN-DL-NDL-W149", name: "Hauz Khas · South Delhi", geohash7: "ttnf98p" },
          { id: "IN-DL-NDL-W044", name: "Rohini Sector 7", geohash7: "ttng24k" },
        ],
      },
    ],
  },
  {
    code: "TN",
    name: "Tamil Nadu",
    cities: [
      {
        code: "MAA",
        name: "Chennai",
        defaultGeohash7: "tf3486m",
        wards: [
          { id: "IN-TN-MAA-W121", name: "Zone 9 · Mylapore / Alwarpet", geohash7: "tf3486m" },
          { id: "IN-TN-MAA-W174", name: "Zone 13 · Adyar / Besant Nagar", geohash7: "tf3429n" },
        ],
      },
      {
        code: "CJB",
        name: "Coimbatore",
        defaultGeohash7: "t9yp53r",
        wards: [{ id: "IN-TN-CJB-W035", name: "RS Puram · Ward 35", geohash7: "t9yp53r" }],
      },
    ],
  },
  {
    code: "TG",
    name: "Telangana",
    cities: [
      {
        code: "HYD",
        name: "Hyderabad",
        defaultGeohash7: "tep694p",
        wards: [
          { id: "IN-TG-HYD-W095", name: "Jubilee Hills · Ward 95", geohash7: "tep694p" },
          { id: "IN-TG-HYD-W104", name: "Madhapur / HITEC", geohash7: "tep682k" },
        ],
      },
    ],
  },
  {
    code: "WB",
    name: "West Bengal",
    cities: [
      {
        code: "CCU",
        name: "Kolkata",
        defaultGeohash7: "tunb92k",
        wards: [
          { id: "IN-WB-CCU-W063", name: "Ward 63 · Park Street / Maidan", geohash7: "tunb92k" },
          { id: "IN-WB-CCU-W086", name: "Ward 86 · Ballygunge", geohash7: "tunb83r" },
        ],
      },
    ],
  },
  {
    code: "GJ",
    name: "Gujarat",
    cities: [
      {
        code: "AMD",
        name: "Ahmedabad",
        defaultGeohash7: "ts5e74m",
        wards: [{ id: "IN-GJ-AMD-W024", name: "Navrangpura · Ward 24", geohash7: "ts5e74m" }],
      },
      {
        code: "STV",
        name: "Surat",
        defaultGeohash7: "tekk68q",
        wards: [{ id: "IN-GJ-STV-W019", name: "Athwa · Ward 19", geohash7: "tekk68q" }],
      },
    ],
  },
  {
    code: "RJ",
    name: "Rajasthan",
    cities: [
      {
        code: "JAI",
        name: "Jaipur",
        defaultGeohash7: "tsj8b4k",
        wards: [{ id: "IN-RJ-JAI-W052", name: "Malviya Nagar · Ward 52", geohash7: "tsj8b4k" }],
      },
    ],
  },
  {
    code: "UP",
    name: "Uttar Pradesh",
    cities: [
      {
        code: "LKO",
        name: "Lucknow",
        defaultGeohash7: "tu1c92r",
        wards: [{ id: "IN-UP-LKO-W038", name: "Hazratganj · Ward 38", geohash7: "tu1c92r" }],
      },
      {
        code: "NOI",
        name: "Noida",
        defaultGeohash7: "ttnf54m",
        wards: [{ id: "IN-UP-NOI-S062", name: "Sector 62", geohash7: "ttnf54m" }],
      },
    ],
  },
  {
    code: "KL",
    name: "Kerala",
    cities: [
      {
        code: "COK",
        name: "Kochi",
        defaultGeohash7: "t9vm48q",
        wards: [{ id: "IN-KL-COK-W061", name: "Ernakulam Central · Ward 61", geohash7: "t9vm48q" }],
      },
      {
        code: "TRV",
        name: "Thiruvananthapuram",
        defaultGeohash7: "t9u5r3k",
        wards: [{ id: "IN-KL-TRV-W027", name: "Palayam · Ward 27", geohash7: "t9u5r3k" }],
      },
    ],
  },
  {
    code: "AP",
    name: "Andhra Pradesh",
    cities: [{ code: "VTZ", name: "Visakhapatnam", defaultGeohash7: "tg87r2m", wards: [{ id: "IN-AP-VTZ-W018", name: "MVP Colony · Ward 18", geohash7: "tg87r2m" }] }],
  },
  {
    code: "AR",
    name: "Arunachal Pradesh",
    cities: [{ code: "HGI", name: "Itanagar", defaultGeohash7: "wh85m4k", wards: [{ id: "IN-AR-HGI-W004", name: "Naharlagun · Ward 4", geohash7: "wh85m4k" }] }],
  },
  {
    code: "AS",
    name: "Assam",
    cities: [{ code: "GAU", name: "Guwahati", defaultGeohash7: "wh22p6n", wards: [{ id: "IN-AS-GAU-W031", name: "Dispur / Beltola · Ward 31", geohash7: "wh22p6n" }] }],
  },
  {
    code: "BR",
    name: "Bihar",
    cities: [{ code: "PAT", name: "Patna", defaultGeohash7: "tug7r5m", wards: [{ id: "IN-BR-PAT-W022", name: "Boring Road · Ward 22", geohash7: "tug7r5m" }] }],
  },
  {
    code: "CG",
    name: "Chhattisgarh",
    cities: [{ code: "RPR", name: "Raipur", defaultGeohash7: "tg63m8p", wards: [{ id: "IN-CG-RPR-W015", name: "Civil Lines · Ward 15", geohash7: "tg63m8p" }] }],
  },
  {
    code: "GA",
    name: "Goa",
    cities: [{ code: "GOI", name: "Panaji", defaultGeohash7: "tdm7n4q", wards: [{ id: "IN-GA-GOI-W009", name: "Fontainhas · Ward 9", geohash7: "tdm7n4q" }] }],
  },
  {
    code: "HR",
    name: "Haryana",
    cities: [{ code: "GGN", name: "Gurugram", defaultGeohash7: "ttnf13p", wards: [{ id: "IN-HR-GGN-W028", name: "DLF Phase 4 · Ward 28", geohash7: "ttnf13p" }] }],
  },
  {
    code: "HP",
    name: "Himachal Pradesh",
    cities: [{ code: "SLV", name: "Shimla", defaultGeohash7: "ttp486k", wards: [{ id: "IN-HP-SLV-W006", name: "Mall Road / Lakkar Bazar", geohash7: "ttp486k" }] }],
  },
  {
    code: "JH",
    name: "Jharkhand",
    cities: [{ code: "IXR", name: "Ranchi", defaultGeohash7: "tu55p7r", wards: [{ id: "IN-JH-IXR-W017", name: "Lalpur · Ward 17", geohash7: "tu55p7r" }] }],
  },
  {
    code: "MP",
    name: "Madhya Pradesh",
    cities: [
      { code: "BHO", name: "Bhopal", defaultGeohash7: "tsn8r4m", wards: [{ id: "IN-MP-BHO-W045", name: "Arera Colony · Ward 45", geohash7: "tsn8r4m" }] },
      { code: "IDR", name: "Indore", defaultGeohash7: "tsj159n", wards: [{ id: "IN-MP-IDR-W012", name: "Vijay Nagar · Ward 12", geohash7: "tsj159n" }] },
    ],
  },
  {
    code: "MN",
    name: "Manipur",
    cities: [{ code: "IMF", name: "Imphal", defaultGeohash7: "wh51k3p", wards: [{ id: "IN-MN-IMF-W011", name: "Thangal Bazar · Ward 11", geohash7: "wh51k3p" }] }],
  },
  {
    code: "ML",
    name: "Meghalaya",
    cities: [{ code: "SHL", name: "Shillong", defaultGeohash7: "wh0e82n", wards: [{ id: "IN-ML-SHL-W007", name: "Laitumkhrah · Ward 7", geohash7: "wh0e82n" }] }],
  },
  {
    code: "MZ",
    name: "Mizoram",
    cities: [{ code: "AJL", name: "Aizawl", defaultGeohash7: "w5g4r9k", wards: [{ id: "IN-MZ-AJL-W003", name: "Dawrpui · Ward 3", geohash7: "w5g4r9k" }] }],
  },
  {
    code: "NL",
    name: "Nagaland",
    cities: [{ code: "KHM", name: "Kohima", defaultGeohash7: "wh64m2q", wards: [{ id: "IN-NL-KHM-W005", name: "High School Colony · Ward 5", geohash7: "wh64m2q" }] }],
  },
  {
    code: "OD",
    name: "Odisha",
    cities: [{ code: "BBI", name: "Bhubaneswar", defaultGeohash7: "tgsp64k", wards: [{ id: "IN-OD-BBI-W029", name: "Saheed Nagar · Ward 29", geohash7: "tgsp64k" }] }],
  },
  {
    code: "PB",
    name: "Punjab",
    cities: [{ code: "ATQ", name: "Amritsar", defaultGeohash7: "tt5r62p", wards: [{ id: "IN-PB-ATQ-W021", name: "Ranjit Avenue · Ward 21", geohash7: "tt5r62p" }] }],
  },
  {
    code: "SK",
    name: "Sikkim",
    cities: [{ code: "GTO", name: "Gangtok", defaultGeohash7: "tuq6k5n", wards: [{ id: "IN-SK-GTO-W008", name: "MG Marg · Ward 8", geohash7: "tuq6k5n" }] }],
  },
  {
    code: "TR",
    name: "Tripura",
    cities: [{ code: "IXA", name: "Agartala", defaultGeohash7: "w5ec29m", wards: [{ id: "IN-TR-IXA-W010", name: "Krishna Nagar · Ward 10", geohash7: "w5ec29m" }] }],
  },
  {
    code: "UK",
    name: "Uttarakhand",
    cities: [{ code: "DED", name: "Dehradun", defaultGeohash7: "ttnx73k", wards: [{ id: "IN-UK-DED-W016", name: "Rajpur Road · Ward 16", geohash7: "ttnx73k" }] }],
  },
  // Union Territories (8)
  {
    code: "AN",
    name: "Andaman & Nicobar Islands",
    cities: [{ code: "IXZ", name: "Sri Vijaya Puram (Port Blair)", defaultGeohash7: "w1e6m4p", wards: [{ id: "IN-AN-IXZ-W002", name: "Aberdeen Bazar · Ward 2", geohash7: "w1e6m4p" }] }],
  },
  {
    code: "CH",
    name: "Chandigarh",
    cities: [{ code: "IXC", name: "Chandigarh", defaultGeohash7: "ttnh49m", wards: [{ id: "IN-CH-IXC-W017", name: "Sector 17", geohash7: "ttnh49m" }] }],
  },
  {
    code: "DN",
    name: "Dadra & Nagar Haveli and Daman & Diu",
    cities: [{ code: "SLV2", name: "Silvassa", defaultGeohash7: "te7y42r", wards: [{ id: "IN-DN-SLV-W004", name: "Amli · Ward 4", geohash7: "te7y42r" }] }],
  },
  {
    code: "JK",
    name: "Jammu & Kashmir",
    cities: [{ code: "SXR", name: "Srinagar", defaultGeohash7: "ttb864n", wards: [{ id: "IN-JK-SXR-W012", name: "Lal Chowk · Ward 12", geohash7: "ttb864n" }] }],
  },
  {
    code: "LA",
    name: "Ladakh",
    cities: [{ code: "IXL", name: "Leh", defaultGeohash7: "ttd9p2k", wards: [{ id: "IN-LA-IXL-W001", name: "Main Market · Ward 1", geohash7: "ttd9p2k" }] }],
  },
  {
    code: "LD",
    name: "Lakshadweep",
    cities: [{ code: "KVT", name: "Kavaratti", defaultGeohash7: "t8ex47q", wards: [{ id: "IN-LD-KVT-W001", name: "Jetty North · Ward 1", geohash7: "t8ex47q" }] }],
  },
  {
    code: "PY",
    name: "Puducherry",
    cities: [{ code: "PNY", name: "Puducherry", defaultGeohash7: "tf28m5k", wards: [{ id: "IN-PY-PNY-W013", name: "White Town · Ward 13", geohash7: "tf28m5k" }] }],
  },
];

export function findLocationByWardId(wardId) {
  for (const st of INDIA_LOCATIONS) {
    for (const city of st.cities) {
      for (const ward of city.wards) {
        if (ward.id === wardId) {
          return { state: st, city, ward, label: `${city.name} · ${ward.name}` };
        }
      }
    }
  }
  const parts = String(wardId || "").split("-");
  const stateCode = parts[1] || "KA";
  const st = INDIA_LOCATIONS.find((s) => s.code === stateCode) || INDIA_LOCATIONS[0];
  const city = st.cities[0];
  const fallbackWard = { id: wardId, name: parts.slice(2).join(" ") || wardId, geohash7: city.defaultGeohash7 };
  return { state: st, city, ward: fallbackWard, label: `${city.name} · ${fallbackWard.name}` };
}

/**
 * Allows travelers, journalists, or citizens in any unlisted village/town/ward
 * to create a canonical ward identifier + valid Base32 geohash_7 cleanly.
 */
export function buildCustomWardRecord(stateCode, cityOrTownName, wardOrLandmark) {
  const st = INDIA_LOCATIONS.find((s) => s.code === stateCode) || INDIA_LOCATIONS[0];
  const cleanCity = String(cityOrTownName || st.cities[0].name).trim();
  const cleanWard = String(wardOrLandmark || "Area 1").trim();
  const citySlug = cleanCity.toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 6) || st.cities[0].code;
  const wardSlug = cleanWard.toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 10) || "AREA1";
  const matchedCity = st.cities.find((c) => c.name.toLowerCase() === cleanCity.toLowerCase()) || st.cities[0];
  const geohash7 = deriveWardGeohash7(matchedCity.defaultGeohash7.slice(0, 5), `${cleanCity}:${cleanWard}`);
  return {
    id: `IN-${st.code}-${citySlug}-${wardSlug}`,
    stateCode: st.code,
    stateName: st.name,
    cityName: cleanCity,
    wardName: cleanWard,
    geohash7,
    label: `${cleanCity} · ${cleanWard}`,
  };
}
