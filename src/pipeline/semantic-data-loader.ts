/**
 * Semantic Data Loader
 * Handles automatic downloading, caching, and parsing of semantic enrichment data.
 * Browser-compatible using storage abstraction layer
 *
 * Data sources:
 * - nam_dict.txt: Name-gender mappings from gender-guesser (~40K names)
 * - cities15000.txt: GeoNames cities with population > 15,000 (~25K cities)
 * - countryInfo.txt: Country names and codes (~250 countries)
 * - admin1CodesASCII.txt: First-level admin divisions (~4K regions)
 *
 * Data is cached using the storage abstraction layer:
 * - Node.js: Platform-specific cache directories
 * - Browser: IndexedDB
 */

import { getStorageProvider, type StorageProvider } from "#storage";
import { join, basename } from "../utils/path.js";

/**
 * Gender code mappings from nam_dict.txt format
 */
const GENDER_CODE_MAP: Record<string, string> = {
  M: "male",
  "1M": "male",
  "?M": "male", // mostly male
  F: "female",
  "1F": "female",
  "?F": "female", // mostly female
  "?": "neutral", // unisex
};

/**
 * Country columns of nam_dict.txt, counted from column 30 (0-indexed), as its
 * header lists them. Each holds a name's frequency in that country as one
 * hexadecimal digit, 1 (rare) to D (extremely common), or a space.
 */
const COUNTRY_COLUMNS: Record<string, number> = {
  gb: 0, ie: 1, us: 2, it: 3, mt: 4, pt: 5, es: 6, fr: 7, be: 8, lu: 9,
  nl: 10, frisia: 11, de: 12, at: 13, ch: 14, is: 15, dk: 16, no: 17, se: 18,
  fi: 19, ee: 20, lv: 21, lt: 22, pl: 23, cz: 24, sk: 25, hu: 26, ro: 27,
  bg: 28, ba: 29, hr: 30, xk: 31, mk: 32, me: 33, rs: 34, si: 35, al: 36,
  gr: 37, ru: 38, by: 39, md: 40, ua: 41, am: 42, az: 43, ge: 44, kz: 45,
  tr: 46, sa: 47, il: 48, cn: 49, in: 50, jp: 51, kr: 52, vn: 53, other: 54,
};

/** Where a name's gender is decided when no locale is asked for. */
const DEFAULT_REGION = ["de", "at", "ch"];

/**
 * Loaded name-gender data
 */
interface NameEntry {
  gender: string;
  localeOverrides?: Record<string, string>;
}

/**
 * Loaded location data
 */
interface CityEntry {
  country: string;
  population: number;
}

interface RegionEntry {
  country: string;
  name: string;
}

/**
 * Semantic data store
 */
interface SemanticData {
  names: Map<string, NameEntry>;
  cities: Map<string, CityEntry>;
  countries: Map<string, string>; // name -> code
  regions: Map<string, RegionEntry>;
  loaded: boolean;
}

// Global data store (lazily loaded)
let semanticData: SemanticData | null = null;

// Cached storage provider
let storageProvider: StorageProvider | null = null;

/**
 * Gets the storage provider (lazily initialized)
 */
async function getStorage(): Promise<StorageProvider> {
  if (storageProvider === null) {
    storageProvider = await getStorageProvider();
  }
  return storageProvider;
}

// =============================================================================
// Cache Directory Management
// =============================================================================

/**
 * Gets the cache directory for semantic data
 * Uses platform-specific cache location (or virtual path in browser)
 */
export async function getSemanticDataCacheDir(): Promise<string> {
  const storage = await getStorage();
  return storage.getCacheDir("semantic-data");
}

/**
 * Gets the path to the data directory (alias for backwards compatibility)
 */
export async function getDataDirectory(): Promise<string> {
  return getSemanticDataCacheDir();
}

// =============================================================================
// Data File Registry
// =============================================================================

/**
 * Semantic data file info
 */
export interface SemanticDataFileInfo {
  /** Filename */
  filename: string;
  /** Download URL */
  url: string;
  /** Whether file is required */
  required: boolean;
  /** Description */
  description: string;
  /** Approximate size */
  size: string;
}

/**
 * Base URL for semantic data files hosted on Hugging Face
 */
const HUGGINGFACE_BASE_URL =
  "https://huggingface.co/datasets/tjruesch/rehydra-semantic/resolve/main";

/**
 * Registry of semantic data files and their download URLs
 */
export const SEMANTIC_DATA_FILES: SemanticDataFileInfo[] = [
  {
    filename: "nam_dict.txt",
    url: `${HUGGINGFACE_BASE_URL}/nam_dict.txt`,
    required: true,
    description: "Name-gender mappings (~40K names)",
    size: "~4.3 MB",
  },
  {
    filename: "cities15000.txt",
    url: `${HUGGINGFACE_BASE_URL}/cities15000.txt`,
    required: true,
    description: "GeoNames cities with population > 15,000",
    size: "~7.8 MB",
  },
  {
    filename: "countryInfo.txt",
    url: `${HUGGINGFACE_BASE_URL}/countryInfo.txt`,
    required: true,
    description: "Country names and codes",
    size: "~31 KB",
  },
  {
    filename: "admin1CodesASCII.txt",
    url: `${HUGGINGFACE_BASE_URL}/admin1CodesASCII.txt`,
    required: false,
    description: "First-level admin divisions (states/regions)",
    size: "~146 KB",
  },
];

// =============================================================================
// Download Functions
// =============================================================================

/**
 * Progress callback for downloads
 */
export type SemanticDownloadProgressCallback = (progress: {
  file: string;
  bytesDownloaded: number;
  totalBytes: number | null;
  percent: number | null;
}) => void;

/**
 * Checks if semantic data is already downloaded
 */
export async function isSemanticDataDownloaded(): Promise<boolean> {
  const storage = await getStorage();
  const dataDir = await getSemanticDataCacheDir();

  try {
    // Check all required files
    for (const file of SEMANTIC_DATA_FILES) {
      if (file.required) {
        const exists = await storage.exists(join(dataDir, file.filename));
        if (!exists) return false;
      }
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * Checks if the semantic data files are available
 * Note: This is now async to work with browser storage
 */
export async function isSemanticDataAvailable(): Promise<boolean> {
  return isSemanticDataDownloaded();
}

/**
 * Downloads a file from URL and returns the data
 */
async function downloadFileData(
  url: string,
  fileName: string,
  onProgress?: SemanticDownloadProgressCallback
): Promise<Uint8Array> {
  const response = await fetch(url, {
    headers: {
      "User-Agent": "rehydra/1.0.0",
    },
  });

  if (!response.ok) {
    if (response.status === 404) {
      throw new Error(`File not found: ${url}`);
    }
    throw new Error(
      `Failed to download ${url}: ${response.status} ${response.statusText}`
    );
  }

  const totalBytes = response.headers.get("content-length");
  const total =
    totalBytes !== null && totalBytes !== "" ? parseInt(totalBytes, 10) : null;

  const reader = response.body?.getReader();
  if (reader === undefined) {
    throw new Error("Response body is not readable");
  }

  const chunks: Uint8Array[] = [];
  let bytesDownloaded = 0;

  // eslint-disable-next-line no-constant-condition
  while (true) {
    const result = await reader.read();

    if (result.done) break;

    const value = result.value as Uint8Array;
    chunks.push(value);
    bytesDownloaded += value.length;

    if (onProgress) {
      onProgress({
        file: fileName,
        bytesDownloaded,
        totalBytes: total,
        percent:
          total !== null && total > 0
            ? Math.round((bytesDownloaded / total) * 100)
            : null,
      });
    }
  }

  // Concatenate all chunks
  const totalLength = chunks.reduce((acc, chunk) => acc + chunk.length, 0);
  const result = new Uint8Array(totalLength);
  let offset = 0;
  for (const chunk of chunks) {
    result.set(chunk, offset);
    offset += chunk.length;
  }

  return result;
}

/**
 * Downloads a file from URL to storage
 */
async function downloadFile(
  url: string,
  destPath: string,
  onProgress?: SemanticDownloadProgressCallback
): Promise<void> {
  const storage = await getStorage();
  const fileName = basename(destPath);

  const data = await downloadFileData(url, fileName, onProgress);
  await storage.writeFile(destPath, data);
}

/**
 * Downloads all semantic data files
 */
export async function downloadSemanticData(
  onProgress?: SemanticDownloadProgressCallback,
  onStatus?: (status: string) => void
): Promise<string> {
  const storage = await getStorage();
  const dataDir = await getSemanticDataCacheDir();

  // Create directory
  await storage.mkdir(dataDir);

  onStatus?.("Downloading semantic enrichment data...");
  onStatus?.(`Cache directory: ${dataDir}`);

  for (const file of SEMANTIC_DATA_FILES) {
    const destPath = join(dataDir, file.filename);

    onStatus?.(`Downloading ${file.description}...`);

    try {
      await downloadFile(file.url, destPath, onProgress);
    } catch (e) {
      if (file.required) {
        throw new Error(
          `Failed to download required file ${file.filename}: ${String(e)}`
        );
      }
      // Optional files can fail silently
      onStatus?.(`Skipping optional file ${file.filename}`);
    }
  }

  onStatus?.("Semantic data download complete!");

  return dataDir;
}

/**
 * Ensures semantic data is available, downloading if needed
 */
export async function ensureSemanticData(
  options: {
    autoDownload?: boolean;
    onProgress?: SemanticDownloadProgressCallback;
    onStatus?: (status: string) => void;
  } = {}
): Promise<string> {
  const { autoDownload = true, onProgress, onStatus } = options;

  const dataDir = await getSemanticDataCacheDir();

  // Check if already downloaded
  const isDownloaded = await isSemanticDataDownloaded();

  if (!isDownloaded) {
    if (!autoDownload) {
      throw new Error(
        `Semantic data not found at ${dataDir}.\n\n` +
          `To download automatically, use:\n` +
          `  createAnonymizer({ semantic: { enabled: true, autoDownload: true } })\n\n` +
          `Or disable semantic masking:\n` +
          `  createAnonymizer({ semantic: { enabled: false } })`
      );
    }

    await downloadSemanticData(onProgress, onStatus);
  } else {
    onStatus?.(`Using cached semantic data: ${dataDir}`);
  }

  return dataDir;
}

/**
 * Clears cached semantic data
 */
export async function clearSemanticDataCache(): Promise<void> {
  const storage = await getStorage();
  const dataDir = await getSemanticDataCacheDir();
  await storage.rm(dataDir, { recursive: true, force: true });
  // Also clear in-memory data
  clearSemanticData();
}

/**
 * Gets info about semantic data files
 */
export async function getSemanticDataInfo(): Promise<{
  files: SemanticDataFileInfo[];
  cacheDir: string;
  totalSize: string;
}> {
  const cacheDir = await getSemanticDataCacheDir();
  return {
    files: SEMANTIC_DATA_FILES,
    cacheDir,
    totalSize: "~4 MB",
  };
}

// =============================================================================
// Data Parsing Functions
// =============================================================================

/**
 * How common a line's name is in the given countries: the sum of 2^digit
 * over their columns (the digits are logarithmic), 0 where none has one.
 */
function frequencyIn(line: string, columns: readonly number[]): number {
  let weight = 0;
  for (const column of columns) {
    const digit = parseInt(line[30 + column] ?? " ", 16);
    if (!isNaN(digit)) weight += 2 ** digit;
  }
  return weight;
}

/**
 * The gender a name has where it is used: the one whose lines are clearly
 * the most common (four times the next, two steps of the dictionary's
 * scale), "neutral" when none is or unisex lines win, undefined when no line
 * has a frequency there.
 */
function decideGender(weights: Map<string, number>): string | undefined {
  const ranked = [...weights.entries()].filter(([, w]) => w > 0).sort((a, b) => b[1] - a[1]);
  const [top, next] = ranked;
  if (top === undefined) return undefined;
  if (top[0] === "neutral") return "neutral";
  if (next !== undefined && top[1] < 4 * next[1]) return "neutral";
  return top[0];
}

/**
 * Parses nam_dict.txt content and extracts name-gender mappings. A name has
 * several lines when its gender differs between countries ("Jan" is female
 * in Britain and male in Germany): its gender is the one that is most common
 * in Germany, Austria and Switzerland, else across all countries, and
 * localeOverrides holds where another country differs.
 *
 * @internal Exported for tests.
 */
export function parseNameDictContent(content: string): Map<string, NameEntry> {
  const all = Object.values(COUNTRY_COLUMNS);
  const region = DEFAULT_REGION.map((code) => COUNTRY_COLUMNS[code]!);
  const countries = Object.entries(COUNTRY_COLUMNS);
  // Per name and gender: weight in the default region, everywhere, and by country.
  const weights = new Map<string, { region: Map<string, number>; all: Map<string, number>; byCountry: Map<string, Map<string, number>> }>();
  const add = (into: Map<string, number>, gender: string, weight: number): void => {
    into.set(gender, (into.get(gender) ?? 0) + weight);
  };

  for (const line of content.split("\n")) {
    // Skip comments and empty lines
    if (line.startsWith("#") || line.trim() === "") continue;

    // Skip lines with '+' in column 30 (expanded umlauts duplicates)
    if (line.length > 29 && line[29] === "+") continue;

    // Format: <gender_code> <name> <spaces> <frequencies>
    const match = line.match(/^(\?[MF]?|1[MF]|[MF])\s+(\S+)/);
    if (!match) continue;
    const [, genderCode, name] = match;
    if (genderCode === undefined || name === undefined || name === "") continue;
    const gender = GENDER_CODE_MAP[genderCode];
    if (gender === undefined) continue;

    const key = name.toLowerCase();
    let entry = weights.get(key);
    if (entry === undefined) {
      entry = { region: new Map(), all: new Map(), byCountry: new Map() };
      weights.set(key, entry);
    }
    add(entry.region, gender, frequencyIn(line, region));
    // A line with no frequency at all still says the name has this gender.
    add(entry.all, gender, Math.max(1, frequencyIn(line, all)));
    for (const [code, column] of countries) {
      const weight = frequencyIn(line, [column]);
      if (weight > 0) {
        let perCountry = entry.byCountry.get(code);
        if (perCountry === undefined) entry.byCountry.set(code, (perCountry = new Map<string, number>()));
        add(perCountry, gender, weight);
      }
    }
  }

  const names = new Map<string, NameEntry>();
  for (const [name, entry] of weights) {
    const gender = decideGender(entry.region) ?? decideGender(entry.all);
    if (gender === undefined) continue;
    const localeOverrides: Record<string, string> = {};
    for (const [code, perCountry] of entry.byCountry) {
      const there = decideGender(perCountry);
      if (there !== undefined && there !== gender) localeOverrides[code] = there;
    }
    names.set(name, {
      gender,
      ...(Object.keys(localeOverrides).length > 0 ? { localeOverrides } : {}),
    });
  }
  return names;
}

/**
 * Parses cities15000.txt content and extracts city data
 * When multiple cities have the same name, keeps the one with highest population
 */
function parseCitiesContent(content: string): Map<string, CityEntry> {
  const cities = new Map<string, CityEntry>();
  const lines = content.split("\n");

  // Helper to add city only if population is higher than existing
  const addCity = (name: string, entry: CityEntry): void => {
    const normalized = name.toLowerCase();
    const existing = cities.get(normalized);
    if (!existing || entry.population > existing.population) {
      cities.set(normalized, entry);
    }
  };

  for (const line of lines) {
    if (line.trim() === "") continue;

    const parts = line.split("\t");
    if (parts.length < 15) continue;

    const name = parts[1];
    const asciiName = parts[2];
    const alternateNames = parts[3]?.split(",") ?? [];
    const countryCode = parts[8];
    const population = parseInt(parts[14] ?? "0", 10);

    if (
      name === undefined ||
      name === "" ||
      countryCode === undefined ||
      countryCode === ""
    )
      continue;

    const cityEntry: CityEntry = { country: countryCode, population };

    // Add main name (prefer higher population)
    addCity(name, cityEntry);

    // Add ASCII name if different (prefer higher population)
    if (
      asciiName !== undefined &&
      asciiName !== "" &&
      asciiName.toLowerCase() !== name.toLowerCase()
    ) {
      addCity(asciiName, cityEntry);
    }

    // Add alternate names (prefer higher population)
    for (const altName of alternateNames) {
      const trimmed = altName.trim();
      if (trimmed && trimmed.length > 2 && !trimmed.includes(",")) {
        addCity(trimmed, cityEntry);
      }
    }
  }

  return cities;
}

/**
 * Generates common country name variations
 */
function getCountryVariations(name: string, code: string): string[] {
  const variations: string[] = [code.toLowerCase()];

  // Common abbreviations and variants
  const variantMap: Record<string, string[]> = {
    "United States": ["USA", "US", "America", "United States of America"],
    "United Kingdom": ["UK", "Britain", "Great Britain", "England"],
    Germany: ["Deutschland"],
    France: ["Frankreich"],
    Spain: ["España", "Espana", "Spanien"],
    Italy: ["Italia", "Italien"],
    Netherlands: ["Holland", "The Netherlands", "Niederlande"],
    Switzerland: ["Schweiz", "Suisse", "Svizzera"],
    Austria: ["Österreich", "Oesterreich"],
    Belgium: ["Belgien", "Belgique"],
    Russia: ["Russland", "Russian Federation"],
    China: ["People's Republic of China", "PRC"],
    Japan: ["Nippon"],
    "South Korea": ["Korea", "Republic of Korea"],
    "United Arab Emirates": ["UAE", "Emirates"],
    "Czech Republic": ["Czechia", "Tschechien"],
  };

  if (variantMap[name]) {
    variations.push(...variantMap[name]);
  }

  return variations;
}

/**
 * Parses countryInfo.txt content and extracts country data
 */
function parseCountriesContent(content: string): Map<string, string> {
  const countries = new Map<string, string>();
  const lines = content.split("\n");

  for (const line of lines) {
    // Skip comments and empty lines
    if (line.startsWith("#") || line.trim() === "") continue;

    const parts = line.split("\t");
    if (parts.length < 5) continue;

    const code = parts[0];
    const name = parts[4];

    if (code === undefined || code === "" || name === undefined || name === "")
      continue;

    // Add country name -> code mapping
    countries.set(name.toLowerCase(), code);

    // Add common variations
    // E.g., "United States" also as "USA", "US", "America"
    const variations = getCountryVariations(name, code);
    for (const variation of variations) {
      countries.set(variation.toLowerCase(), code);
    }
  }

  return countries;
}

/**
 * Parses admin1CodesASCII.txt content and extracts region data
 */
function parseRegionsContent(content: string): Map<string, RegionEntry> {
  const regions = new Map<string, RegionEntry>();
  const lines = content.split("\n");

  for (const line of lines) {
    if (line.trim() === "") continue;

    const parts = line.split("\t");
    if (parts.length < 2) continue;

    const code = parts[0]; // Format: "US.CA"
    const name = parts[1];
    const asciiName = parts[2];

    if (code === undefined || code === "" || name === undefined || name === "")
      continue;

    const [countryCode] = code.split(".");
    if (countryCode === undefined || countryCode === "") continue;

    const regionEntry: RegionEntry = { country: countryCode, name };

    // Add region name
    regions.set(name.toLowerCase(), regionEntry);

    // Add ASCII name if different
    if (
      asciiName !== undefined &&
      asciiName !== "" &&
      asciiName.toLowerCase() !== name.toLowerCase()
    ) {
      regions.set(asciiName.toLowerCase(), regionEntry);
    }
  }

  return regions;
}

// =============================================================================
// Data Loading and Lookup
// =============================================================================

/**
 * Initializes semantic data (downloads if needed, then loads)
 */
export async function initializeSemanticData(
  options: {
    autoDownload?: boolean;
    onProgress?: SemanticDownloadProgressCallback;
    onStatus?: (status: string) => void;
  } = {}
): Promise<void> {
  // Ensure data is downloaded
  await ensureSemanticData(options);

  // Load the data
  await loadSemanticData();
}

/**
 * Loads semantic data from cached files
 * @throws Error if required data files are not available
 */
export async function loadSemanticData(): Promise<SemanticData> {
  if (semanticData !== null && semanticData.loaded === true) {
    return semanticData;
  }

  const storage = await getStorage();
  const dataDir = await getSemanticDataCacheDir();

  const isAvailable = await isSemanticDataAvailable();
  if (!isAvailable) {
    throw new Error(
      `Semantic data files not found in ${dataDir}. ` +
        `Use ensureSemanticData() or createAnonymizer({ semantic: { enabled: true, autoDownload: true } }) to download.`
    );
  }

  // Load and parse files
  // The original nam_dict.txt is ISO-8859-1; the copy on Hugging Face is
  // UTF-8. Read as latin1, "Jörg" in UTF-8 would never match.
  let nameDictContent = await storage.readTextFile(join(dataDir, "nam_dict.txt"), "utf8");
  if (nameDictContent.includes("\uFFFD")) {
    nameDictContent = await storage.readTextFile(join(dataDir, "nam_dict.txt"), "latin1");
  }
  const names = parseNameDictContent(nameDictContent);

  const citiesContent = await storage.readTextFile(
    join(dataDir, "cities15000.txt")
  );
  const cities = parseCitiesContent(citiesContent);

  const countriesContent = await storage.readTextFile(
    join(dataDir, "countryInfo.txt")
  );
  const countries = parseCountriesContent(countriesContent);

  // admin1 file is optional
  let regions = new Map<string, RegionEntry>();
  try {
    const regionsContent = await storage.readTextFile(
      join(dataDir, "admin1CodesASCII.txt")
    );
    regions = parseRegionsContent(regionsContent);
  } catch {
    // admin1 file is optional
  }

  semanticData = {
    names,
    cities,
    countries,
    regions,
    loaded: true,
  };

  return semanticData;
}

/**
 * Gets the loaded semantic data (loads if not already loaded)
 * Note: This is now async to work with browser storage
 */
export async function getSemanticData(): Promise<SemanticData> {
  if (semanticData === null || semanticData.loaded !== true) {
    return loadSemanticData();
  }
  return semanticData;
}

/**
 * Gets the loaded semantic data synchronously
 * Returns null if data is not yet loaded
 * Use this for performance-critical code paths after initial loading
 */
export function getSemanticDataSync(): SemanticData | null {
  if (semanticData === null || semanticData.loaded !== true) {
    return null;
  }
  return semanticData;
}

/**
 * Clears the loaded semantic data (useful for testing)
 */
export function clearSemanticData(): void {
  semanticData = null;
}

/**
 * Looks up gender for a name
 */
export async function lookupGender(
  name: string,
  locale?: string
): Promise<string | undefined> {
  const data = await getSemanticData();
  const entry = data.names.get(name.toLowerCase());

  if (entry === undefined) return undefined;

  // Check for locale-specific override
  if (
    locale !== undefined &&
    locale !== "" &&
    entry.localeOverrides !== undefined &&
    entry.localeOverrides[locale] !== undefined
  ) {
    return entry.localeOverrides[locale];
  }

  return entry.gender;
}

/**
 * Population threshold for "major" cities that take precedence over regions
 */
const MAJOR_CITY_POPULATION = 500000;

/**
 * Continents and large named geographic areas (larger than any single country).
 * Checked before countries so that "Europe", "South America", etc. are not
 * misclassified when a country happens to share a substring.
 */
export const MACRO_REGIONS: Set<string> = new Set([
  // Continents
  "africa", "antarctica", "asia", "europe", "oceania",
  "north america", "south america",
  // Sub-continental / commonly referenced geographic areas
  "middle east", "southeast asia", "east asia", "south asia", "central asia",
  "western europe", "eastern europe", "northern europe", "southern europe", "central europe",
  "central america", "the caribbean", "caribbean",
  "north africa", "sub-saharan africa", "west africa", "east africa", "southern africa",
  "pacific", "south pacific", "north atlantic", "south atlantic",
  "latin america", "scandinavia", "balkans", "caucasus", "levant",
  "arctic", "indian subcontinent", "polynesia", "melanesia", "micronesia",
]);

/**
 * Looks up location type (city, country, or region)
 * Priority: macro-region > country > major city (pop > 500K) > region > other cities
 */
export async function lookupLocationType(
  location: string
): Promise<
  { type: "city" | "country" | "region" | "macro-region"; countryCode?: string } | undefined
> {
  const data = await getSemanticData();
  const normalized = location.toLowerCase().trim();

  // Check macro-regions FIRST (continents, large geographic areas)
  if (MACRO_REGIONS.has(normalized)) {
    return { type: "macro-region" };
  }

  // Check countries (to avoid "USA" being matched as a city)
  const countryCode = data.countries.get(normalized);
  if (countryCode !== undefined) {
    return { type: "country", countryCode };
  }

  // Check cities - if it's a major city (pop > 500K), prioritize it over regions
  const city = data.cities.get(normalized);
  if (city && city.population >= MAJOR_CITY_POPULATION) {
    return { type: "city", countryCode: city.country };
  }

  // Check regions
  const region = data.regions.get(normalized);
  if (region) {
    return { type: "region", countryCode: region.country };
  }

  // Check remaining cities (smaller cities)
  if (city) {
    return { type: "city", countryCode: city.country };
  }

  return undefined;
}

/**
 * Gets statistics about loaded data
 */
export function getDataStats(): {
  names: number;
  cities: number;
  countries: number;
  regions: number;
  loaded: boolean;
} {
  if (semanticData === null || semanticData.loaded !== true) {
    return { names: 0, cities: 0, countries: 0, regions: 0, loaded: false };
  }

  return {
    names: semanticData.names.size,
    cities: semanticData.cities.size,
    countries: semanticData.countries.size,
    regions: semanticData.regions.size,
    loaded: true,
  };
}
