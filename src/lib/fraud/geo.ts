// Coarse city hints for the supporting impossible-travel rule. A city name only, never a
// street or coordinates from a device: the log stays coarse on purpose (§7.4). An unknown
// city simply cannot trigger the rule.

/** Approximate city centres (lat, lon), enough for a "> 300 km apart" test. */
export const CITIES: Readonly<Record<string, readonly [number, number]>> = {
  Pune: [18.52, 73.86],
  Mumbai: [19.08, 72.88],
  Nashik: [20.0, 73.79],
  Nagpur: [21.15, 79.09],
  Ahmedabad: [23.02, 72.57],
  Jaipur: [26.91, 75.79],
  Delhi: [28.61, 77.21],
  Lucknow: [26.85, 80.95],
  Kolkata: [22.57, 88.36],
  Hyderabad: [17.39, 78.49],
  Bengaluru: [12.97, 77.59],
  Chennai: [13.08, 80.27],
  Kochi: [9.93, 76.27],
  Goa: [15.5, 73.83],
};

export const isKnownCity = (city: unknown): city is string => typeof city === "string" && Object.hasOwn(CITIES, city);

/** Great-circle distance between two known cities in km, or null if either is unknown. */
export function distanceKm(a: string, b: string): number | null {
  if (!isKnownCity(a) || !isKnownCity(b)) return null;
  const [lat1, lon1] = CITIES[a];
  const [lat2, lon2] = CITIES[b];
  const rad = Math.PI / 180;
  const dLat = (lat2 - lat1) * rad;
  const dLon = (lon2 - lon1) * rad;
  const h = Math.sin(dLat / 2) ** 2 + Math.cos(lat1 * rad) * Math.cos(lat2 * rad) * Math.sin(dLon / 2) ** 2;
  return 2 * 6371 * Math.asin(Math.sqrt(h));
}
