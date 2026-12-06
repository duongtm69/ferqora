/**
 * @ferqora/sdk — Official TypeScript SDK for FERQORA Commerce API v1.0
 * Matches specs/openapi-v1.yaml (Storefront, Admin, and Integrations)
 * Clean-room implementation — Apache-2.0
 */

// === BEGIN GENERATED ISO 4217 REGISTRY (scripts/sync_iso4217_registry.py) ===
// DO NOT EDIT MANUALLY. Run `python3 scripts/sync_iso4217_registry.py --generate`.

export type CurrencyStatus = 'active' | 'deprecated' | 'withdrawn' | 'non_commerce';
export type CurrencyCategory =
  | 'commerce'
  | 'fund'
  | 'precious_metal'
  | 'supranational_unit'
  | 'testing'
  | 'no_currency'
  | 'historic';

export interface CurrencyMetadata {
  readonly code: string;
  readonly numeric_code: string | null;
  readonly name: string;
  readonly minor_units: number | null;
  readonly status: CurrencyStatus;
  readonly category: CurrencyCategory;
  readonly symbol: string;
  readonly non_decimal_subunit: boolean;
  readonly withdrawn_date: string | null;
}

export const CURRENCY_DATASET_VERSION = "2026-09-17.1" as const;
export const CURRENCY_DATASET_SOURCE = "ISO 4217 Maintenance Agency (SIX Financial Information AG) \u2014 List One (list-one.xml) & List Three (list-three.xml)" as const;
export const CURRENCY_DATASET_LIST_ONE_PUBLISHED = "2026-09-17" as const;
export const CURRENCY_DATASET_RETRIEVED_DATE = "2026-11-23" as const;

export const ISO4217_CURRENCY_LIST: readonly CurrencyMetadata[] = [
  {"code": "AED", "numeric_code": "784", "name": "UAE Dirham", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "AED", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "AFN", "numeric_code": "971", "name": "Afghani", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "AFN", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "ALL", "numeric_code": "008", "name": "Lek", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "ALL", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "AMD", "numeric_code": "051", "name": "Armenian Dram", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "AMD", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "ANG", "numeric_code": "532", "name": "Netherlands Antillean Guilder", "minor_units": null, "status": "withdrawn", "category": "historic", "symbol": "ANG", "non_decimal_subunit": false, "withdrawn_date": "2025-03"},
  {"code": "AOA", "numeric_code": "973", "name": "Kwanza", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "AOA", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "ARS", "numeric_code": "032", "name": "Argentine Peso", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "ARS", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "AUD", "numeric_code": "036", "name": "Australian Dollar", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "A$", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "AWG", "numeric_code": "533", "name": "Aruban Florin", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "AWG", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "AZN", "numeric_code": "944", "name": "Azerbaijan Manat", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "₼", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "BAM", "numeric_code": "977", "name": "Convertible Mark", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "BAM", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "BBD", "numeric_code": "052", "name": "Barbados Dollar", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "BBD", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "BDT", "numeric_code": "050", "name": "Taka", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "BDT", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "BGN", "numeric_code": "975", "name": "Bulgarian Lev", "minor_units": null, "status": "withdrawn", "category": "historic", "symbol": "BGN", "non_decimal_subunit": false, "withdrawn_date": "2026-01"},
  {"code": "BHD", "numeric_code": "048", "name": "Bahraini Dinar", "minor_units": 3, "status": "active", "category": "commerce", "symbol": "BHD", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "BIF", "numeric_code": "108", "name": "Burundi Franc", "minor_units": 0, "status": "active", "category": "commerce", "symbol": "BIF", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "BMD", "numeric_code": "060", "name": "Bermudian Dollar", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "BMD", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "BND", "numeric_code": "096", "name": "Brunei Dollar", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "BND", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "BOB", "numeric_code": "068", "name": "Boliviano", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "BOB", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "BOV", "numeric_code": "984", "name": "Mvdol", "minor_units": 2, "status": "non_commerce", "category": "fund", "symbol": "BOV", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "BRL", "numeric_code": "986", "name": "Brazilian Real", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "R$", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "BSD", "numeric_code": "044", "name": "Bahamian Dollar", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "BSD", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "BTN", "numeric_code": "064", "name": "Ngultrum", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "BTN", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "BWP", "numeric_code": "072", "name": "Pula", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "BWP", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "BYN", "numeric_code": "933", "name": "Belarusian Ruble", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "BYN", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "BYR", "numeric_code": "974", "name": "Belarusian Ruble", "minor_units": null, "status": "withdrawn", "category": "historic", "symbol": "BYR", "non_decimal_subunit": false, "withdrawn_date": "2017-01"},
  {"code": "BZD", "numeric_code": "084", "name": "Belize Dollar", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "BZD", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "CAD", "numeric_code": "124", "name": "Canadian Dollar", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "CA$", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "CDF", "numeric_code": "976", "name": "Congolese Franc", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "CDF", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "CHE", "numeric_code": "947", "name": "WIR Euro", "minor_units": 2, "status": "non_commerce", "category": "fund", "symbol": "CHE", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "CHF", "numeric_code": "756", "name": "Swiss Franc", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "CHF", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "CHW", "numeric_code": "948", "name": "WIR Franc", "minor_units": 2, "status": "non_commerce", "category": "fund", "symbol": "CHW", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "CLF", "numeric_code": "990", "name": "Unidad de Fomento", "minor_units": 4, "status": "non_commerce", "category": "fund", "symbol": "CLF", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "CLP", "numeric_code": "152", "name": "Chilean Peso", "minor_units": 0, "status": "active", "category": "commerce", "symbol": "CLP", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "CNY", "numeric_code": "156", "name": "Yuan Renminbi", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "CN¥", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "COP", "numeric_code": "170", "name": "Colombian Peso", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "COP", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "COU", "numeric_code": "970", "name": "Unidad de Valor Real", "minor_units": 2, "status": "non_commerce", "category": "fund", "symbol": "COU", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "CRC", "numeric_code": "188", "name": "Costa Rican Colon", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "₡", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "CUC", "numeric_code": "931", "name": "Peso Convertible", "minor_units": null, "status": "withdrawn", "category": "historic", "symbol": "CUC", "non_decimal_subunit": false, "withdrawn_date": "2021-06"},
  {"code": "CUP", "numeric_code": "192", "name": "Cuban Peso", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "CUP", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "CVE", "numeric_code": "132", "name": "Cabo Verde Escudo", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "CVE", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "CZK", "numeric_code": "203", "name": "Czech Koruna", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "Kč", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "DJF", "numeric_code": "262", "name": "Djibouti Franc", "minor_units": 0, "status": "active", "category": "commerce", "symbol": "DJF", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "DKK", "numeric_code": "208", "name": "Danish Krone", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "DKK", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "DOP", "numeric_code": "214", "name": "Dominican Peso", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "DOP", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "DZD", "numeric_code": "012", "name": "Algerian Dinar", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "DZD", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "EGP", "numeric_code": "818", "name": "Egyptian Pound", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "EGP", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "ERN", "numeric_code": "232", "name": "Nakfa", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "ERN", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "ETB", "numeric_code": "230", "name": "Ethiopian Birr", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "ETB", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "EUR", "numeric_code": "978", "name": "Euro", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "€", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "FJD", "numeric_code": "242", "name": "Fiji Dollar", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "FJD", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "FKP", "numeric_code": "238", "name": "Falkland Islands Pound", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "FKP", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "GBP", "numeric_code": "826", "name": "Pound Sterling", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "£", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "GEL", "numeric_code": "981", "name": "Lari", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "₾", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "GHS", "numeric_code": "936", "name": "Ghana Cedi", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "₵", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "GIP", "numeric_code": "292", "name": "Gibraltar Pound", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "GIP", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "GMD", "numeric_code": "270", "name": "Dalasi", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "GMD", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "GNF", "numeric_code": "324", "name": "Guinean Franc", "minor_units": 0, "status": "active", "category": "commerce", "symbol": "GNF", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "GTQ", "numeric_code": "320", "name": "Quetzal", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "GTQ", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "GYD", "numeric_code": "328", "name": "Guyana Dollar", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "GYD", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "HKD", "numeric_code": "344", "name": "Hong Kong Dollar", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "HK$", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "HNL", "numeric_code": "340", "name": "Lempira", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "HNL", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "HRK", "numeric_code": "191", "name": "Kuna", "minor_units": null, "status": "withdrawn", "category": "historic", "symbol": "HRK", "non_decimal_subunit": false, "withdrawn_date": "2023-01"},
  {"code": "HTG", "numeric_code": "332", "name": "Gourde", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "HTG", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "HUF", "numeric_code": "348", "name": "Forint", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "Ft", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "IDR", "numeric_code": "360", "name": "Rupiah", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "Rp", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "ILS", "numeric_code": "376", "name": "New Israeli Sheqel", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "₪", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "INR", "numeric_code": "356", "name": "Indian Rupee", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "₹", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "IQD", "numeric_code": "368", "name": "Iraqi Dinar", "minor_units": 3, "status": "active", "category": "commerce", "symbol": "IQD", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "IRR", "numeric_code": "364", "name": "Iranian Rial", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "IRR", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "ISK", "numeric_code": "352", "name": "Iceland Krona", "minor_units": 0, "status": "active", "category": "commerce", "symbol": "ISK", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "JMD", "numeric_code": "388", "name": "Jamaican Dollar", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "JMD", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "JOD", "numeric_code": "400", "name": "Jordanian Dinar", "minor_units": 3, "status": "active", "category": "commerce", "symbol": "JOD", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "JPY", "numeric_code": "392", "name": "Yen", "minor_units": 0, "status": "active", "category": "commerce", "symbol": "¥", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "KES", "numeric_code": "404", "name": "Kenyan Shilling", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "KES", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "KGS", "numeric_code": "417", "name": "Som", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "KGS", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "KHR", "numeric_code": "116", "name": "Riel", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "៛", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "KMF", "numeric_code": "174", "name": "Comorian Franc", "minor_units": 0, "status": "active", "category": "commerce", "symbol": "KMF", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "KPW", "numeric_code": "408", "name": "North Korean Won", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "KPW", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "KRW", "numeric_code": "410", "name": "Won", "minor_units": 0, "status": "active", "category": "commerce", "symbol": "₩", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "KWD", "numeric_code": "414", "name": "Kuwaiti Dinar", "minor_units": 3, "status": "active", "category": "commerce", "symbol": "KD", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "KYD", "numeric_code": "136", "name": "Cayman Islands Dollar", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "KYD", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "KZT", "numeric_code": "398", "name": "Tenge", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "₸", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "LAK", "numeric_code": "418", "name": "Lao Kip", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "₭", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "LBP", "numeric_code": "422", "name": "Lebanese Pound", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "LBP", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "LKR", "numeric_code": "144", "name": "Sri Lanka Rupee", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "LKR", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "LRD", "numeric_code": "430", "name": "Liberian Dollar", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "LRD", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "LSL", "numeric_code": "426", "name": "Loti", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "LSL", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "LTL", "numeric_code": "440", "name": "Lithuanian Litas", "minor_units": null, "status": "withdrawn", "category": "historic", "symbol": "LTL", "non_decimal_subunit": false, "withdrawn_date": "2014-12"},
  {"code": "LVL", "numeric_code": "428", "name": "Latvian Lats", "minor_units": null, "status": "withdrawn", "category": "historic", "symbol": "LVL", "non_decimal_subunit": false, "withdrawn_date": "2014-01"},
  {"code": "LYD", "numeric_code": "434", "name": "Libyan Dinar", "minor_units": 3, "status": "active", "category": "commerce", "symbol": "LYD", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "MAD", "numeric_code": "504", "name": "Moroccan Dirham", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "MAD", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "MDL", "numeric_code": "498", "name": "Moldovan Leu", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "MDL", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "MGA", "numeric_code": "969", "name": "Malagasy Ariary", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "MGA", "non_decimal_subunit": true, "withdrawn_date": null},
  {"code": "MKD", "numeric_code": "807", "name": "Denar", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "MKD", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "MMK", "numeric_code": "104", "name": "Kyat", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "MMK", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "MNT", "numeric_code": "496", "name": "Tugrik", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "₮", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "MOP", "numeric_code": "446", "name": "Pataca", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "MOP", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "MRO", "numeric_code": "478", "name": "Ouguiya", "minor_units": null, "status": "withdrawn", "category": "historic", "symbol": "MRO", "non_decimal_subunit": false, "withdrawn_date": "2017-12"},
  {"code": "MRU", "numeric_code": "929", "name": "Ouguiya", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "MRU", "non_decimal_subunit": true, "withdrawn_date": null},
  {"code": "MUR", "numeric_code": "480", "name": "Mauritius Rupee", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "MUR", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "MVR", "numeric_code": "462", "name": "Rufiyaa", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "MVR", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "MWK", "numeric_code": "454", "name": "Malawi Kwacha", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "MWK", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "MXN", "numeric_code": "484", "name": "Mexican Peso", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "MX$", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "MXV", "numeric_code": "979", "name": "Mexican Unidad de Inversion (UDI)", "minor_units": 2, "status": "non_commerce", "category": "fund", "symbol": "MXV", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "MYR", "numeric_code": "458", "name": "Malaysian Ringgit", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "RM", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "MZN", "numeric_code": "943", "name": "Mozambique Metical", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "MZN", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "NAD", "numeric_code": "516", "name": "Namibia Dollar", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "NAD", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "NGN", "numeric_code": "566", "name": "Naira", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "₦", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "NIO", "numeric_code": "558", "name": "Cordoba Oro", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "NIO", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "NOK", "numeric_code": "578", "name": "Norwegian Krone", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "NOK", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "NPR", "numeric_code": "524", "name": "Nepalese Rupee", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "NPR", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "NZD", "numeric_code": "554", "name": "New Zealand Dollar", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "NZ$", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "OMR", "numeric_code": "512", "name": "Rial Omani", "minor_units": 3, "status": "active", "category": "commerce", "symbol": "OMR", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "PAB", "numeric_code": "590", "name": "Balboa", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "PAB", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "PEN", "numeric_code": "604", "name": "Sol", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "PEN", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "PGK", "numeric_code": "598", "name": "Kina", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "PGK", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "PHP", "numeric_code": "608", "name": "Philippine Peso", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "₱", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "PKR", "numeric_code": "586", "name": "Pakistan Rupee", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "PKR", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "PLN", "numeric_code": "985", "name": "Zloty", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "zł", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "PYG", "numeric_code": "600", "name": "Guarani", "minor_units": 0, "status": "active", "category": "commerce", "symbol": "₲", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "QAR", "numeric_code": "634", "name": "Qatari Rial", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "QAR", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "RON", "numeric_code": "946", "name": "Romanian Leu", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "RON", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "RSD", "numeric_code": "941", "name": "Serbian Dinar", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "RSD", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "RUB", "numeric_code": "643", "name": "Russian Ruble", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "₽", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "RWF", "numeric_code": "646", "name": "Rwanda Franc", "minor_units": 0, "status": "active", "category": "commerce", "symbol": "RWF", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "SAR", "numeric_code": "682", "name": "Saudi Riyal", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "SAR", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "SBD", "numeric_code": "090", "name": "Solomon Islands Dollar", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "SBD", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "SCR", "numeric_code": "690", "name": "Seychelles Rupee", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "SCR", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "SDG", "numeric_code": "938", "name": "Sudanese Pound", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "SDG", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "SEK", "numeric_code": "752", "name": "Swedish Krona", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "SEK", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "SGD", "numeric_code": "702", "name": "Singapore Dollar", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "S$", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "SHP", "numeric_code": "654", "name": "Saint Helena Pound", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "SHP", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "SLE", "numeric_code": "925", "name": "Leone", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "SLE", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "SLL", "numeric_code": "694", "name": "Leone", "minor_units": null, "status": "withdrawn", "category": "historic", "symbol": "SLL", "non_decimal_subunit": false, "withdrawn_date": "2023-12"},
  {"code": "SOS", "numeric_code": "706", "name": "Somali Shilling", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "SOS", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "SRD", "numeric_code": "968", "name": "Surinam Dollar", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "SRD", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "SSP", "numeric_code": "728", "name": "South Sudanese Pound", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "SSP", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "STD", "numeric_code": "678", "name": "Dobra", "minor_units": null, "status": "withdrawn", "category": "historic", "symbol": "STD", "non_decimal_subunit": false, "withdrawn_date": "2017-12"},
  {"code": "STN", "numeric_code": "930", "name": "Dobra", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "STN", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "SVC", "numeric_code": "222", "name": "El Salvador Colon", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "SVC", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "SYP", "numeric_code": "760", "name": "Syrian Pound", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "SYP", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "SZL", "numeric_code": "748", "name": "Lilangeni", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "SZL", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "THB", "numeric_code": "764", "name": "Baht", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "฿", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "TJS", "numeric_code": "972", "name": "Somoni", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "TJS", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "TMT", "numeric_code": "934", "name": "Turkmenistan New Manat", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "TMT", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "TND", "numeric_code": "788", "name": "Tunisian Dinar", "minor_units": 3, "status": "active", "category": "commerce", "symbol": "TND", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "TOP", "numeric_code": "776", "name": "Pa’anga", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "TOP", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "TRY", "numeric_code": "949", "name": "Turkish Lira", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "₺", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "TTD", "numeric_code": "780", "name": "Trinidad and Tobago Dollar", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "TTD", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "TWD", "numeric_code": "901", "name": "New Taiwan Dollar", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "NT$", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "TZS", "numeric_code": "834", "name": "Tanzanian Shilling", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "TZS", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "UAH", "numeric_code": "980", "name": "Hryvnia", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "₴", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "UGX", "numeric_code": "800", "name": "Uganda Shilling", "minor_units": 0, "status": "active", "category": "commerce", "symbol": "UGX", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "USD", "numeric_code": "840", "name": "US Dollar", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "$", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "USN", "numeric_code": "997", "name": "US Dollar (Next day)", "minor_units": 2, "status": "non_commerce", "category": "fund", "symbol": "USN", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "UYI", "numeric_code": "940", "name": "Uruguay Peso en Unidades Indexadas (UI)", "minor_units": 0, "status": "non_commerce", "category": "fund", "symbol": "UYI", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "UYU", "numeric_code": "858", "name": "Peso Uruguayo", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "UYU", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "UYW", "numeric_code": "927", "name": "Unidad Previsional", "minor_units": 4, "status": "non_commerce", "category": "fund", "symbol": "UYW", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "UZS", "numeric_code": "860", "name": "Uzbekistan Sum", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "UZS", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "VED", "numeric_code": "926", "name": "Bolívar Soberano", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "VED", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "VEF", "numeric_code": "937", "name": "Bolívar", "minor_units": null, "status": "withdrawn", "category": "historic", "symbol": "VEF", "non_decimal_subunit": false, "withdrawn_date": "2018-08"},
  {"code": "VES", "numeric_code": "928", "name": "Bolívar Soberano", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "VES", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "VND", "numeric_code": "704", "name": "Dong", "minor_units": 0, "status": "active", "category": "commerce", "symbol": "₫", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "VUV", "numeric_code": "548", "name": "Vatu", "minor_units": 0, "status": "active", "category": "commerce", "symbol": "VUV", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "WST", "numeric_code": "882", "name": "Tala", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "WST", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "XAD", "numeric_code": "396", "name": "Arab Accounting Dinar", "minor_units": 2, "status": "non_commerce", "category": "fund", "symbol": "XAD", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "XAF", "numeric_code": "950", "name": "CFA Franc BEAC", "minor_units": 0, "status": "active", "category": "commerce", "symbol": "XAF", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "XAG", "numeric_code": "961", "name": "Silver", "minor_units": null, "status": "non_commerce", "category": "precious_metal", "symbol": "XAG", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "XAU", "numeric_code": "959", "name": "Gold", "minor_units": null, "status": "non_commerce", "category": "precious_metal", "symbol": "XAU", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "XBA", "numeric_code": "955", "name": "Bond Markets Unit European Composite Unit (EURCO)", "minor_units": null, "status": "non_commerce", "category": "supranational_unit", "symbol": "XBA", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "XBB", "numeric_code": "956", "name": "Bond Markets Unit European Monetary Unit (E.M.U.-6)", "minor_units": null, "status": "non_commerce", "category": "supranational_unit", "symbol": "XBB", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "XBC", "numeric_code": "957", "name": "Bond Markets Unit European Unit of Account 9 (E.U.A.-9)", "minor_units": null, "status": "non_commerce", "category": "supranational_unit", "symbol": "XBC", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "XBD", "numeric_code": "958", "name": "Bond Markets Unit European Unit of Account 17 (E.U.A.-17)", "minor_units": null, "status": "non_commerce", "category": "supranational_unit", "symbol": "XBD", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "XCD", "numeric_code": "951", "name": "East Caribbean Dollar", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "XCD", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "XCG", "numeric_code": "532", "name": "Caribbean Guilder", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "XCG", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "XDR", "numeric_code": "960", "name": "SDR (Special Drawing Right)", "minor_units": null, "status": "non_commerce", "category": "supranational_unit", "symbol": "XDR", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "XOF", "numeric_code": "952", "name": "CFA Franc BCEAO", "minor_units": 0, "status": "active", "category": "commerce", "symbol": "XOF", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "XPD", "numeric_code": "964", "name": "Palladium", "minor_units": null, "status": "non_commerce", "category": "precious_metal", "symbol": "XPD", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "XPF", "numeric_code": "953", "name": "CFP Franc", "minor_units": 0, "status": "active", "category": "commerce", "symbol": "XPF", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "XPT", "numeric_code": "962", "name": "Platinum", "minor_units": null, "status": "non_commerce", "category": "precious_metal", "symbol": "XPT", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "XSU", "numeric_code": "994", "name": "Sucre", "minor_units": null, "status": "non_commerce", "category": "supranational_unit", "symbol": "XSU", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "XTS", "numeric_code": "963", "name": "Codes specifically reserved for testing purposes", "minor_units": null, "status": "non_commerce", "category": "testing", "symbol": "XTS", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "XUA", "numeric_code": "965", "name": "ADB Unit of Account", "minor_units": null, "status": "non_commerce", "category": "supranational_unit", "symbol": "XUA", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "XXX", "numeric_code": "999", "name": "The codes assigned for transactions where no currency is involved", "minor_units": null, "status": "non_commerce", "category": "no_currency", "symbol": "XXX", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "YER", "numeric_code": "886", "name": "Yemeni Rial", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "YER", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "ZAR", "numeric_code": "710", "name": "Rand", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "ZAR", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "ZMW", "numeric_code": "967", "name": "Zambian Kwacha", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "ZMW", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "ZWG", "numeric_code": "924", "name": "Zimbabwe Gold", "minor_units": 2, "status": "active", "category": "commerce", "symbol": "ZWG", "non_decimal_subunit": false, "withdrawn_date": null},
  {"code": "ZWL", "numeric_code": "932", "name": "Zimbabwe Dollar", "minor_units": null, "status": "withdrawn", "category": "historic", "symbol": "ZWL", "non_decimal_subunit": false, "withdrawn_date": "2024-09"},
] as const;

export const ACTIVE_COMMERCE_CURRENCY_LIST: readonly CurrencyMetadata[] = ISO4217_CURRENCY_LIST.filter((entry) => entry.status === 'active');

export const ISO4217_CURRENCY_MAP: Readonly<Record<string, CurrencyMetadata>> = Object.fromEntries(ISO4217_CURRENCY_LIST.map((entry) => [entry.code, entry]));

export const ACTIVE_COMMERCE_CURRENCY_COUNT = 155 as const;
// === END GENERATED ISO 4217 REGISTRY ===

// === BEGIN GENERATED ISO 3166 REGISTRY (scripts/sync_iso3166_registry.py) ===
export const GEOGRAPHY_DATASET_VERSION = "2026-11-24.cldr49.1" as const;
export const GEOGRAPHY_DATASET_LICENSE = "Unicode-3.0" as const;
export const GEOGRAPHY_ISO_3166_1_PARITY = "NOT_VERIFIED" as const;
export const GEOGRAPHY_ISO_3166_2_OFFICIAL_PARITY = "NOT_VERIFIED" as const;

export type GeographicEntityType =
  | 'sovereign_state'
  | 'dependent_territory'
  | 'special_administrative_region'
  | 'constituent_or_overseas_part'
  | 'antarctic_or_international'
  | 'other_geographic_entity';

export type CountryLifecycleStatus =
  | 'officially_assigned'
  | 'withdrawn'
  | 'deprecated_alias'
  | 'exceptionally_reserved'
  | 'user_assigned';

export type SubdivisionProvenanceStatus =
  | 'iso_mapped_cldr_derived'
  | 'cldr_only'
  | 'deprecated'
  | 'unknown'
  | 'ferqora_local_extension';

export type PostalCodeRequirement = 'required' | 'optional' | 'not_used';
export type SubdivisionRequirement = 'required' | 'optional' | 'not_used';

export interface CountryMetadata {
  readonly alpha2: string;
  readonly alpha3: string;
  readonly numeric: string;
  readonly stable_id: string;
  readonly source_code: string;
  readonly code_provenance: string;
  readonly official_name_en: string;
  readonly localized_names: Readonly<Record<string, string>>;
  readonly entity_type: GeographicEntityType;
  readonly lifecycle_status: CountryLifecycleStatus;
  readonly postal_code_requirement: PostalCodeRequirement;
  readonly subdivision_requirement: SubdivisionRequirement;
  readonly primary_subdivision_kind: string;
  readonly advisory_postal_pattern: string | null;
  readonly has_iso3166_2_subdivisions: boolean;
}

export interface HistoricalCountryMetadata {
  readonly alpha2: string;
  readonly alpha3: string | null;
  readonly numeric: string | null;
  readonly stable_id: string;
  readonly source_code: string;
  readonly code_provenance: string;
  readonly name_en: string;
  readonly lifecycle_status: CountryLifecycleStatus;
  readonly replacement_codes: readonly string[];
}

export const ISO3166_COUNTRIES: readonly CountryMetadata[] = [
  {"alpha2": "AD", "alpha3": "AND", "numeric": "020", "stable_id": "geo_country_ad", "source_code": "AD", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Andorra", "localized_names": {"en": "Andorra", "vi": "Andorra", "ja": "アンドラ", "de": "Andorra", "fr": "Andorre"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "AE", "alpha3": "ARE", "numeric": "784", "stable_id": "geo_country_ae", "source_code": "AE", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "United Arab Emirates", "localized_names": {"en": "United Arab Emirates", "vi": "Các Tiểu Vương quốc Ả Rập Thống nhất", "ja": "アラブ首長国連邦", "de": "Vereinigte Arabische Emirate", "fr": "Émirats arabes unis"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "required", "primary_subdivision_kind": "emirate", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "AF", "alpha3": "AFG", "numeric": "004", "stable_id": "geo_country_af", "source_code": "AF", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Afghanistan", "localized_names": {"en": "Afghanistan", "vi": "Afghanistan", "ja": "アフガニスタン", "de": "Afghanistan", "fr": "Afghanistan"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "AG", "alpha3": "ATG", "numeric": "028", "stable_id": "geo_country_ag", "source_code": "AG", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Antigua & Barbuda", "localized_names": {"en": "Antigua & Barbuda", "vi": "Antigua và Barbuda", "ja": "アンティグア・バーブーダ", "de": "Antigua und Barbuda", "fr": "Antigua-et-Barbuda"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "AI", "alpha3": "AIA", "numeric": "660", "stable_id": "geo_country_ai", "source_code": "AI", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Anguilla", "localized_names": {"en": "Anguilla", "vi": "Anguilla", "ja": "アンギラ", "de": "Anguilla", "fr": "Anguilla"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "AL", "alpha3": "ALB", "numeric": "008", "stable_id": "geo_country_al", "source_code": "AL", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Albania", "localized_names": {"en": "Albania", "vi": "Albania", "ja": "アルバニア", "de": "Albanien", "fr": "Albanie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "AM", "alpha3": "ARM", "numeric": "051", "stable_id": "geo_country_am", "source_code": "AM", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Armenia", "localized_names": {"en": "Armenia", "vi": "Armenia", "ja": "アルメニア", "de": "Armenien", "fr": "Arménie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "AO", "alpha3": "AGO", "numeric": "024", "stable_id": "geo_country_ao", "source_code": "AO", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Angola", "localized_names": {"en": "Angola", "vi": "Angola", "ja": "アンゴラ", "de": "Angola", "fr": "Angola"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "AQ", "alpha3": "ATA", "numeric": "010", "stable_id": "geo_country_aq", "source_code": "AQ", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Antarctica", "localized_names": {"en": "Antarctica", "vi": "Nam Cực", "ja": "南極", "de": "Antarktis", "fr": "Antarctique"}, "entity_type": "antarctic_or_international", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "AR", "alpha3": "ARG", "numeric": "032", "stable_id": "geo_country_ar", "source_code": "AR", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Argentina", "localized_names": {"en": "Argentina", "vi": "Argentina", "ja": "アルゼンチン", "de": "Argentinien", "fr": "Argentine"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "required", "primary_subdivision_kind": "province", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "AS", "alpha3": "ASM", "numeric": "016", "stable_id": "geo_country_as", "source_code": "AS", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "American Samoa", "localized_names": {"en": "American Samoa", "vi": "Samoa thuộc Mỹ", "ja": "米領サモア", "de": "Amerikanisch-Samoa", "fr": "Samoa américaines"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "AT", "alpha3": "AUT", "numeric": "040", "stable_id": "geo_country_at", "source_code": "AT", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Austria", "localized_names": {"en": "Austria", "vi": "Áo", "ja": "オーストリア", "de": "Österreich", "fr": "Autriche"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "state", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "AU", "alpha3": "AUS", "numeric": "036", "stable_id": "geo_country_au", "source_code": "AU", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Australia", "localized_names": {"en": "Australia", "vi": "Úc", "ja": "オーストラリア", "de": "Australien", "fr": "Australie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "required", "primary_subdivision_kind": "state", "advisory_postal_pattern": "^\\d{4}$", "has_iso3166_2_subdivisions": true},
  {"alpha2": "AW", "alpha3": "ABW", "numeric": "533", "stable_id": "geo_country_aw", "source_code": "AW", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Aruba", "localized_names": {"en": "Aruba", "vi": "Aruba", "ja": "アルバ", "de": "Aruba", "fr": "Aruba"}, "entity_type": "constituent_or_overseas_part", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "AX", "alpha3": "ALA", "numeric": "248", "stable_id": "geo_country_ax", "source_code": "AX", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Åland Islands", "localized_names": {"en": "Åland Islands", "vi": "Quần đảo Åland", "ja": "オーランド諸島", "de": "Ålandinseln", "fr": "Îles Åland"}, "entity_type": "constituent_or_overseas_part", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "AZ", "alpha3": "AZE", "numeric": "031", "stable_id": "geo_country_az", "source_code": "AZ", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Azerbaijan", "localized_names": {"en": "Azerbaijan", "vi": "Azerbaijan", "ja": "アゼルバイジャン", "de": "Aserbaidschan", "fr": "Azerbaïdjan"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "BA", "alpha3": "BIH", "numeric": "070", "stable_id": "geo_country_ba", "source_code": "BA", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Bosnia & Herzegovina", "localized_names": {"en": "Bosnia & Herzegovina", "vi": "Bosnia và Herzegovina", "ja": "ボスニア・ヘルツェゴビナ", "de": "Bosnien und Herzegowina", "fr": "Bosnie-Herzégovine"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "BB", "alpha3": "BRB", "numeric": "052", "stable_id": "geo_country_bb", "source_code": "BB", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Barbados", "localized_names": {"en": "Barbados", "vi": "Barbados", "ja": "バルバドス", "de": "Barbados", "fr": "Barbade"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "parish", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "BD", "alpha3": "BGD", "numeric": "050", "stable_id": "geo_country_bd", "source_code": "BD", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Bangladesh", "localized_names": {"en": "Bangladesh", "vi": "Bangladesh", "ja": "バングラデシュ", "de": "Bangladesch", "fr": "Bangladesh"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "BE", "alpha3": "BEL", "numeric": "056", "stable_id": "geo_country_be", "source_code": "BE", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Belgium", "localized_names": {"en": "Belgium", "vi": "Bỉ", "ja": "ベルギー", "de": "Belgien", "fr": "Belgique"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "BF", "alpha3": "BFA", "numeric": "854", "stable_id": "geo_country_bf", "source_code": "BF", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Burkina Faso", "localized_names": {"en": "Burkina Faso", "vi": "Burkina Faso", "ja": "ブルキナファソ", "de": "Burkina Faso", "fr": "Burkina Faso"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "BG", "alpha3": "BGR", "numeric": "100", "stable_id": "geo_country_bg", "source_code": "BG", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Bulgaria", "localized_names": {"en": "Bulgaria", "vi": "Bulgaria", "ja": "ブルガリア", "de": "Bulgarien", "fr": "Bulgarie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "BH", "alpha3": "BHR", "numeric": "048", "stable_id": "geo_country_bh", "source_code": "BH", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Bahrain", "localized_names": {"en": "Bahrain", "vi": "Bahrain", "ja": "バーレーン", "de": "Bahrain", "fr": "Bahreïn"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "BI", "alpha3": "BDI", "numeric": "108", "stable_id": "geo_country_bi", "source_code": "BI", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Burundi", "localized_names": {"en": "Burundi", "vi": "Burundi", "ja": "ブルンジ", "de": "Burundi", "fr": "Burundi"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "BJ", "alpha3": "BEN", "numeric": "204", "stable_id": "geo_country_bj", "source_code": "BJ", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Benin", "localized_names": {"en": "Benin", "vi": "Benin", "ja": "ベナン", "de": "Benin", "fr": "Bénin"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "BL", "alpha3": "BLM", "numeric": "652", "stable_id": "geo_country_bl", "source_code": "BL", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "St. Barthélemy", "localized_names": {"en": "St. Barthélemy", "vi": "St. Barthélemy", "ja": "サン・バルテルミー", "de": "St. Barthélemy", "fr": "Saint-Barthélemy"}, "entity_type": "constituent_or_overseas_part", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "BM", "alpha3": "BMU", "numeric": "060", "stable_id": "geo_country_bm", "source_code": "BM", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Bermuda", "localized_names": {"en": "Bermuda", "vi": "Bermuda", "ja": "バミューダ", "de": "Bermuda", "fr": "Bermudes"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "BN", "alpha3": "BRN", "numeric": "096", "stable_id": "geo_country_bn", "source_code": "BN", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Brunei", "localized_names": {"en": "Brunei", "vi": "Brunei", "ja": "ブルネイ", "de": "Brunei Darussalam", "fr": "Brunei"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "BO", "alpha3": "BOL", "numeric": "068", "stable_id": "geo_country_bo", "source_code": "BO", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Bolivia", "localized_names": {"en": "Bolivia", "vi": "Bolivia", "ja": "ボリビア", "de": "Bolivien", "fr": "Bolivie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "BQ", "alpha3": "BES", "numeric": "535", "stable_id": "geo_country_bq", "source_code": "BQ", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Caribbean Netherlands", "localized_names": {"en": "Caribbean Netherlands", "vi": "Ca-ri-bê Hà Lan", "ja": "オランダ領カリブ", "de": "Karibische Niederlande", "fr": "Pays-Bas caribéens"}, "entity_type": "constituent_or_overseas_part", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "BR", "alpha3": "BRA", "numeric": "076", "stable_id": "geo_country_br", "source_code": "BR", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Brazil", "localized_names": {"en": "Brazil", "vi": "Brazil", "ja": "ブラジル", "de": "Brasilien", "fr": "Brésil"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "required", "primary_subdivision_kind": "state", "advisory_postal_pattern": "^\\d{5}-?\\d{3}$", "has_iso3166_2_subdivisions": true},
  {"alpha2": "BS", "alpha3": "BHS", "numeric": "044", "stable_id": "geo_country_bs", "source_code": "BS", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Bahamas", "localized_names": {"en": "Bahamas", "vi": "Bahamas", "ja": "バハマ", "de": "Bahamas", "fr": "Bahamas"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "BT", "alpha3": "BTN", "numeric": "064", "stable_id": "geo_country_bt", "source_code": "BT", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Bhutan", "localized_names": {"en": "Bhutan", "vi": "Bhutan", "ja": "ブータン", "de": "Bhutan", "fr": "Bhoutan"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "BV", "alpha3": "BVT", "numeric": "074", "stable_id": "geo_country_bv", "source_code": "BV", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Bouvet Island", "localized_names": {"en": "Bouvet Island", "vi": "Đảo Bouvet", "ja": "ブーベ島", "de": "Bouvetinsel", "fr": "Île Bouvet"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "BW", "alpha3": "BWA", "numeric": "072", "stable_id": "geo_country_bw", "source_code": "BW", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Botswana", "localized_names": {"en": "Botswana", "vi": "Botswana", "ja": "ボツワナ", "de": "Botsuana", "fr": "Botswana"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "BY", "alpha3": "BLR", "numeric": "112", "stable_id": "geo_country_by", "source_code": "BY", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Belarus", "localized_names": {"en": "Belarus", "vi": "Belarus", "ja": "ベラルーシ", "de": "Belarus", "fr": "Biélorussie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "BZ", "alpha3": "BLZ", "numeric": "084", "stable_id": "geo_country_bz", "source_code": "BZ", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Belize", "localized_names": {"en": "Belize", "vi": "Belize", "ja": "ベリーズ", "de": "Belize", "fr": "Belize"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "CA", "alpha3": "CAN", "numeric": "124", "stable_id": "geo_country_ca", "source_code": "CA", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Canada", "localized_names": {"en": "Canada", "vi": "Canada", "ja": "カナダ", "de": "Kanada", "fr": "Canada"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "required", "primary_subdivision_kind": "province", "advisory_postal_pattern": "^[A-Z]\\d[A-Z]\\s?\\d[A-Z]\\d$", "has_iso3166_2_subdivisions": true},
  {"alpha2": "CC", "alpha3": "CCK", "numeric": "166", "stable_id": "geo_country_cc", "source_code": "CC", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Cocos (Keeling) Islands", "localized_names": {"en": "Cocos (Keeling) Islands", "vi": "Quần đảo Cocos (Keeling)", "ja": "ココス(キーリング)諸島", "de": "Kokosinseln", "fr": "Îles Cocos"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "CD", "alpha3": "COD", "numeric": "180", "stable_id": "geo_country_cd", "source_code": "CD", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Congo - Kinshasa", "localized_names": {"en": "Congo - Kinshasa", "vi": "Congo - Kinshasa", "ja": "コンゴ民主共和国(キンシャサ)", "de": "Kongo-Kinshasa", "fr": "Congo-Kinshasa"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "CF", "alpha3": "CAF", "numeric": "140", "stable_id": "geo_country_cf", "source_code": "CF", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Central African Republic", "localized_names": {"en": "Central African Republic", "vi": "Cộng hòa Trung Phi", "ja": "中央アフリカ共和国", "de": "Zentralafrikanische Republik", "fr": "République centrafricaine"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "CG", "alpha3": "COG", "numeric": "178", "stable_id": "geo_country_cg", "source_code": "CG", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Congo - Brazzaville", "localized_names": {"en": "Congo - Brazzaville", "vi": "Congo - Brazzaville", "ja": "コンゴ共和国(ブラザビル)", "de": "Kongo-Brazzaville", "fr": "Congo-Brazzaville"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "CH", "alpha3": "CHE", "numeric": "756", "stable_id": "geo_country_ch", "source_code": "CH", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Switzerland", "localized_names": {"en": "Switzerland", "vi": "Thụy Sĩ", "ja": "スイス", "de": "Schweiz", "fr": "Suisse"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "canton", "advisory_postal_pattern": "^\\d{4}$", "has_iso3166_2_subdivisions": true},
  {"alpha2": "CI", "alpha3": "CIV", "numeric": "384", "stable_id": "geo_country_ci", "source_code": "CI", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Côte d’Ivoire", "localized_names": {"en": "Côte d’Ivoire", "vi": "Côte d’Ivoire", "ja": "コートジボワール", "de": "Côte d’Ivoire", "fr": "Côte d’Ivoire"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "CK", "alpha3": "COK", "numeric": "184", "stable_id": "geo_country_ck", "source_code": "CK", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Cook Islands", "localized_names": {"en": "Cook Islands", "vi": "Quần đảo Cook", "ja": "クック諸島", "de": "Cookinseln", "fr": "Îles Cook"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "CL", "alpha3": "CHL", "numeric": "152", "stable_id": "geo_country_cl", "source_code": "CL", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Chile", "localized_names": {"en": "Chile", "vi": "Chile", "ja": "チリ", "de": "Chile", "fr": "Chili"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "CM", "alpha3": "CMR", "numeric": "120", "stable_id": "geo_country_cm", "source_code": "CM", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Cameroon", "localized_names": {"en": "Cameroon", "vi": "Cameroon", "ja": "カメルーン", "de": "Kamerun", "fr": "Cameroun"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "CN", "alpha3": "CHN", "numeric": "156", "stable_id": "geo_country_cn", "source_code": "CN", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "China", "localized_names": {"en": "China", "vi": "Trung Quốc", "ja": "中国", "de": "China", "fr": "Chine"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "required", "primary_subdivision_kind": "province", "advisory_postal_pattern": "^\\d{6}$", "has_iso3166_2_subdivisions": true},
  {"alpha2": "CO", "alpha3": "COL", "numeric": "170", "stable_id": "geo_country_co", "source_code": "CO", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Colombia", "localized_names": {"en": "Colombia", "vi": "Colombia", "ja": "コロンビア", "de": "Kolumbien", "fr": "Colombie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "CR", "alpha3": "CRI", "numeric": "188", "stable_id": "geo_country_cr", "source_code": "CR", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Costa Rica", "localized_names": {"en": "Costa Rica", "vi": "Costa Rica", "ja": "コスタリカ", "de": "Costa Rica", "fr": "Costa Rica"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "CU", "alpha3": "CUB", "numeric": "192", "stable_id": "geo_country_cu", "source_code": "CU", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Cuba", "localized_names": {"en": "Cuba", "vi": "Cuba", "ja": "キューバ", "de": "Kuba", "fr": "Cuba"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "CV", "alpha3": "CPV", "numeric": "132", "stable_id": "geo_country_cv", "source_code": "CV", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Cape Verde", "localized_names": {"en": "Cape Verde", "vi": "Cape Verde", "ja": "カーボベルデ", "de": "Cabo Verde", "fr": "Cap-Vert"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "CW", "alpha3": "CUW", "numeric": "531", "stable_id": "geo_country_cw", "source_code": "CW", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Curaçao", "localized_names": {"en": "Curaçao", "vi": "Curaçao", "ja": "キュラソー", "de": "Curaçao", "fr": "Curaçao"}, "entity_type": "constituent_or_overseas_part", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "CX", "alpha3": "CXR", "numeric": "162", "stable_id": "geo_country_cx", "source_code": "CX", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Christmas Island", "localized_names": {"en": "Christmas Island", "vi": "Đảo Giáng Sinh", "ja": "クリスマス島", "de": "Weihnachtsinsel", "fr": "Île Christmas"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "CY", "alpha3": "CYP", "numeric": "196", "stable_id": "geo_country_cy", "source_code": "CY", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Cyprus", "localized_names": {"en": "Cyprus", "vi": "Síp", "ja": "キプロス", "de": "Zypern", "fr": "Chypre"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "CZ", "alpha3": "CZE", "numeric": "203", "stable_id": "geo_country_cz", "source_code": "CZ", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Czechia", "localized_names": {"en": "Czechia", "vi": "Séc", "ja": "チェコ", "de": "Tschechien", "fr": "Tchéquie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "DE", "alpha3": "DEU", "numeric": "276", "stable_id": "geo_country_de", "source_code": "DE", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Germany", "localized_names": {"en": "Germany", "vi": "Đức", "ja": "ドイツ", "de": "Deutschland", "fr": "Allemagne"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "state", "advisory_postal_pattern": "^\\d{5}$", "has_iso3166_2_subdivisions": true},
  {"alpha2": "DJ", "alpha3": "DJI", "numeric": "262", "stable_id": "geo_country_dj", "source_code": "DJ", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Djibouti", "localized_names": {"en": "Djibouti", "vi": "Djibouti", "ja": "ジブチ", "de": "Dschibuti", "fr": "Djibouti"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "DK", "alpha3": "DNK", "numeric": "208", "stable_id": "geo_country_dk", "source_code": "DK", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Denmark", "localized_names": {"en": "Denmark", "vi": "Đan Mạch", "ja": "デンマーク", "de": "Dänemark", "fr": "Danemark"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "DM", "alpha3": "DMA", "numeric": "212", "stable_id": "geo_country_dm", "source_code": "DM", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Dominica", "localized_names": {"en": "Dominica", "vi": "Dominica", "ja": "ドミニカ国", "de": "Dominica", "fr": "Dominique"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "DO", "alpha3": "DOM", "numeric": "214", "stable_id": "geo_country_do", "source_code": "DO", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Dominican Republic", "localized_names": {"en": "Dominican Republic", "vi": "Cộng hòa Dominica", "ja": "ドミニカ共和国", "de": "Dominikanische Republik", "fr": "République dominicaine"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "DZ", "alpha3": "DZA", "numeric": "012", "stable_id": "geo_country_dz", "source_code": "DZ", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Algeria", "localized_names": {"en": "Algeria", "vi": "Algeria", "ja": "アルジェリア", "de": "Algerien", "fr": "Algérie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "EC", "alpha3": "ECU", "numeric": "218", "stable_id": "geo_country_ec", "source_code": "EC", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Ecuador", "localized_names": {"en": "Ecuador", "vi": "Ecuador", "ja": "エクアドル", "de": "Ecuador", "fr": "Équateur"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "EE", "alpha3": "EST", "numeric": "233", "stable_id": "geo_country_ee", "source_code": "EE", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Estonia", "localized_names": {"en": "Estonia", "vi": "Estonia", "ja": "エストニア", "de": "Estland", "fr": "Estonie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "EG", "alpha3": "EGY", "numeric": "818", "stable_id": "geo_country_eg", "source_code": "EG", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Egypt", "localized_names": {"en": "Egypt", "vi": "Ai Cập", "ja": "エジプト", "de": "Ägypten", "fr": "Égypte"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "EH", "alpha3": "ESH", "numeric": "732", "stable_id": "geo_country_eh", "source_code": "EH", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Western Sahara", "localized_names": {"en": "Western Sahara", "vi": "Tây Sahara", "ja": "西サハラ", "de": "Westsahara", "fr": "Sahara occidental"}, "entity_type": "other_geographic_entity", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "ER", "alpha3": "ERI", "numeric": "232", "stable_id": "geo_country_er", "source_code": "ER", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Eritrea", "localized_names": {"en": "Eritrea", "vi": "Eritrea", "ja": "エリトリア", "de": "Eritrea", "fr": "Érythrée"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "ES", "alpha3": "ESP", "numeric": "724", "stable_id": "geo_country_es", "source_code": "ES", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Spain", "localized_names": {"en": "Spain", "vi": "Tây Ban Nha", "ja": "スペイン", "de": "Spanien", "fr": "Espagne"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "required", "primary_subdivision_kind": "province", "advisory_postal_pattern": "^\\d{5}$", "has_iso3166_2_subdivisions": true},
  {"alpha2": "ET", "alpha3": "ETH", "numeric": "231", "stable_id": "geo_country_et", "source_code": "ET", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Ethiopia", "localized_names": {"en": "Ethiopia", "vi": "Ethiopia", "ja": "エチオピア", "de": "Äthiopien", "fr": "Éthiopie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "FI", "alpha3": "FIN", "numeric": "246", "stable_id": "geo_country_fi", "source_code": "FI", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Finland", "localized_names": {"en": "Finland", "vi": "Phần Lan", "ja": "フィンランド", "de": "Finnland", "fr": "Finlande"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "FJ", "alpha3": "FJI", "numeric": "242", "stable_id": "geo_country_fj", "source_code": "FJ", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Fiji", "localized_names": {"en": "Fiji", "vi": "Fiji", "ja": "フィジー", "de": "Fidschi", "fr": "Fidji"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "FK", "alpha3": "FLK", "numeric": "238", "stable_id": "geo_country_fk", "source_code": "FK", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Falkland Islands", "localized_names": {"en": "Falkland Islands", "vi": "Quần đảo Falkland", "ja": "フォークランド諸島", "de": "Falklandinseln", "fr": "Îles Malouines"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "FM", "alpha3": "FSM", "numeric": "583", "stable_id": "geo_country_fm", "source_code": "FM", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Micronesia", "localized_names": {"en": "Micronesia", "vi": "Micronesia", "ja": "ミクロネシア連邦", "de": "Mikronesien", "fr": "Micronésie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "FO", "alpha3": "FRO", "numeric": "234", "stable_id": "geo_country_fo", "source_code": "FO", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Faroe Islands", "localized_names": {"en": "Faroe Islands", "vi": "Quần đảo Faroe", "ja": "フェロー諸島", "de": "Färöer", "fr": "Îles Féroé"}, "entity_type": "constituent_or_overseas_part", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "FR", "alpha3": "FRA", "numeric": "250", "stable_id": "geo_country_fr", "source_code": "FR", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "France", "localized_names": {"en": "France", "vi": "Pháp", "ja": "フランス", "de": "Frankreich", "fr": "France"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": "^\\d{5}$", "has_iso3166_2_subdivisions": true},
  {"alpha2": "GA", "alpha3": "GAB", "numeric": "266", "stable_id": "geo_country_ga", "source_code": "GA", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Gabon", "localized_names": {"en": "Gabon", "vi": "Gabon", "ja": "ガボン", "de": "Gabun", "fr": "Gabon"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "GB", "alpha3": "GBR", "numeric": "826", "stable_id": "geo_country_gb", "source_code": "GB", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "United Kingdom", "localized_names": {"en": "United Kingdom", "vi": "Vương quốc Anh", "ja": "イギリス", "de": "Vereinigtes Königreich", "fr": "Royaume-Uni"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "nation", "advisory_postal_pattern": "^[A-Z]{1,2}\\d[A-Z\\d]?\\s?\\d[A-Z]{2}$", "has_iso3166_2_subdivisions": true},
  {"alpha2": "GD", "alpha3": "GRD", "numeric": "308", "stable_id": "geo_country_gd", "source_code": "GD", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Grenada", "localized_names": {"en": "Grenada", "vi": "Grenada", "ja": "グレナダ", "de": "Grenada", "fr": "Grenade"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "GE", "alpha3": "GEO", "numeric": "268", "stable_id": "geo_country_ge", "source_code": "GE", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Georgia", "localized_names": {"en": "Georgia", "vi": "Georgia", "ja": "ジョージア", "de": "Georgien", "fr": "Géorgie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "GF", "alpha3": "GUF", "numeric": "254", "stable_id": "geo_country_gf", "source_code": "GF", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "French Guiana", "localized_names": {"en": "French Guiana", "vi": "Guiana thuộc Pháp", "ja": "仏領ギアナ", "de": "Französisch-Guayana", "fr": "Guyane française"}, "entity_type": "constituent_or_overseas_part", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "GG", "alpha3": "GGY", "numeric": "831", "stable_id": "geo_country_gg", "source_code": "GG", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Guernsey", "localized_names": {"en": "Guernsey", "vi": "Guernsey", "ja": "ガーンジー", "de": "Guernsey", "fr": "Guernesey"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "GH", "alpha3": "GHA", "numeric": "288", "stable_id": "geo_country_gh", "source_code": "GH", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Ghana", "localized_names": {"en": "Ghana", "vi": "Ghana", "ja": "ガーナ", "de": "Ghana", "fr": "Ghana"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "GI", "alpha3": "GIB", "numeric": "292", "stable_id": "geo_country_gi", "source_code": "GI", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Gibraltar", "localized_names": {"en": "Gibraltar", "vi": "Gibraltar", "ja": "ジブラルタル", "de": "Gibraltar", "fr": "Gibraltar"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "GL", "alpha3": "GRL", "numeric": "304", "stable_id": "geo_country_gl", "source_code": "GL", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Greenland", "localized_names": {"en": "Greenland", "vi": "Greenland", "ja": "グリーンランド", "de": "Grönland", "fr": "Groenland"}, "entity_type": "constituent_or_overseas_part", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "GM", "alpha3": "GMB", "numeric": "270", "stable_id": "geo_country_gm", "source_code": "GM", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Gambia", "localized_names": {"en": "Gambia", "vi": "Gambia", "ja": "ガンビア", "de": "Gambia", "fr": "Gambie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "GN", "alpha3": "GIN", "numeric": "324", "stable_id": "geo_country_gn", "source_code": "GN", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Guinea", "localized_names": {"en": "Guinea", "vi": "Guinea", "ja": "ギニア", "de": "Guinea", "fr": "Guinée"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "GP", "alpha3": "GLP", "numeric": "312", "stable_id": "geo_country_gp", "source_code": "GP", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Guadeloupe", "localized_names": {"en": "Guadeloupe", "vi": "Guadeloupe", "ja": "グアドループ", "de": "Guadeloupe", "fr": "Guadeloupe"}, "entity_type": "constituent_or_overseas_part", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "GQ", "alpha3": "GNQ", "numeric": "226", "stable_id": "geo_country_gq", "source_code": "GQ", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Equatorial Guinea", "localized_names": {"en": "Equatorial Guinea", "vi": "Guinea Xích Đạo", "ja": "赤道ギニア", "de": "Äquatorialguinea", "fr": "Guinée équatoriale"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "GR", "alpha3": "GRC", "numeric": "300", "stable_id": "geo_country_gr", "source_code": "GR", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Greece", "localized_names": {"en": "Greece", "vi": "Hy Lạp", "ja": "ギリシャ", "de": "Griechenland", "fr": "Grèce"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "GS", "alpha3": "SGS", "numeric": "239", "stable_id": "geo_country_gs", "source_code": "GS", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "South Georgia & South Sandwich Islands", "localized_names": {"en": "South Georgia & South Sandwich Islands", "vi": "Nam Georgia & Quần đảo Nam Sandwich", "ja": "サウスジョージア・サウスサンドウィッチ諸島", "de": "Südgeorgien und die Südlichen Sandwichinseln", "fr": "Géorgie du Sud-et-les Îles Sandwich du Sud"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "GT", "alpha3": "GTM", "numeric": "320", "stable_id": "geo_country_gt", "source_code": "GT", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Guatemala", "localized_names": {"en": "Guatemala", "vi": "Guatemala", "ja": "グアテマラ", "de": "Guatemala", "fr": "Guatemala"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "GU", "alpha3": "GUM", "numeric": "316", "stable_id": "geo_country_gu", "source_code": "GU", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Guam", "localized_names": {"en": "Guam", "vi": "Guam", "ja": "グアム", "de": "Guam", "fr": "Guam"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "GW", "alpha3": "GNB", "numeric": "624", "stable_id": "geo_country_gw", "source_code": "GW", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Guinea-Bissau", "localized_names": {"en": "Guinea-Bissau", "vi": "Guinea-Bissau", "ja": "ギニアビサウ", "de": "Guinea-Bissau", "fr": "Guinée-Bissau"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "GY", "alpha3": "GUY", "numeric": "328", "stable_id": "geo_country_gy", "source_code": "GY", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Guyana", "localized_names": {"en": "Guyana", "vi": "Guyana", "ja": "ガイアナ", "de": "Guyana", "fr": "Guyana"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "HK", "alpha3": "HKG", "numeric": "344", "stable_id": "geo_country_hk", "source_code": "HK", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Hong Kong SAR China", "localized_names": {"en": "Hong Kong SAR China", "vi": "Đặc khu Hành chính Hồng Kông, Trung Quốc", "ja": "中華人民共和国香港特別行政区", "de": "Sonderverwaltungsregion Hongkong", "fr": "R.A.S. chinoise de Hong Kong"}, "entity_type": "special_administrative_region", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "HM", "alpha3": "HMD", "numeric": "334", "stable_id": "geo_country_hm", "source_code": "HM", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Heard Island & McDonald Islands", "localized_names": {"en": "Heard Island & McDonald Islands", "vi": "Quần đảo Heard và McDonald", "ja": "ハード島・マクドナルド諸島", "de": "Heard und McDonaldinseln", "fr": "Îles Heard-et-MacDonald"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "HN", "alpha3": "HND", "numeric": "340", "stable_id": "geo_country_hn", "source_code": "HN", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Honduras", "localized_names": {"en": "Honduras", "vi": "Honduras", "ja": "ホンジュラス", "de": "Honduras", "fr": "Honduras"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "HR", "alpha3": "HRV", "numeric": "191", "stable_id": "geo_country_hr", "source_code": "HR", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Croatia", "localized_names": {"en": "Croatia", "vi": "Croatia", "ja": "クロアチア", "de": "Kroatien", "fr": "Croatie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "HT", "alpha3": "HTI", "numeric": "332", "stable_id": "geo_country_ht", "source_code": "HT", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Haiti", "localized_names": {"en": "Haiti", "vi": "Haiti", "ja": "ハイチ", "de": "Haiti", "fr": "Haïti"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "HU", "alpha3": "HUN", "numeric": "348", "stable_id": "geo_country_hu", "source_code": "HU", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Hungary", "localized_names": {"en": "Hungary", "vi": "Hungary", "ja": "ハンガリー", "de": "Ungarn", "fr": "Hongrie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "ID", "alpha3": "IDN", "numeric": "360", "stable_id": "geo_country_id", "source_code": "ID", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Indonesia", "localized_names": {"en": "Indonesia", "vi": "Indonesia", "ja": "インドネシア", "de": "Indonesien", "fr": "Indonésie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "required", "primary_subdivision_kind": "province", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "IE", "alpha3": "IRL", "numeric": "372", "stable_id": "geo_country_ie", "source_code": "IE", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Ireland", "localized_names": {"en": "Ireland", "vi": "Ireland", "ja": "アイルランド", "de": "Irland", "fr": "Irlande"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "county", "advisory_postal_pattern": "^[A-Z\\d]{3}\\s?[A-Z\\d]{4}$", "has_iso3166_2_subdivisions": true},
  {"alpha2": "IL", "alpha3": "ISR", "numeric": "376", "stable_id": "geo_country_il", "source_code": "IL", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Israel", "localized_names": {"en": "Israel", "vi": "Israel", "ja": "イスラエル", "de": "Israel", "fr": "Israël"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "IM", "alpha3": "IMN", "numeric": "833", "stable_id": "geo_country_im", "source_code": "IM", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Isle of Man", "localized_names": {"en": "Isle of Man", "vi": "Đảo Man", "ja": "マン島", "de": "Isle of Man", "fr": "Île de Man"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "IN", "alpha3": "IND", "numeric": "356", "stable_id": "geo_country_in", "source_code": "IN", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "India", "localized_names": {"en": "India", "vi": "Ấn Độ", "ja": "インド", "de": "Indien", "fr": "Inde"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "required", "primary_subdivision_kind": "state", "advisory_postal_pattern": "^\\d{6}$", "has_iso3166_2_subdivisions": true},
  {"alpha2": "IO", "alpha3": "IOT", "numeric": "086", "stable_id": "geo_country_io", "source_code": "IO", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "British Indian Ocean Territory", "localized_names": {"en": "British Indian Ocean Territory", "vi": "Lãnh thổ Ấn Độ Dương thuộc Anh", "ja": "英領インド洋地域", "de": "Britisches Territorium im Indischen Ozean", "fr": "Territoire britannique de l’océan Indien"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "IQ", "alpha3": "IRQ", "numeric": "368", "stable_id": "geo_country_iq", "source_code": "IQ", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Iraq", "localized_names": {"en": "Iraq", "vi": "Iraq", "ja": "イラク", "de": "Irak", "fr": "Irak"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "IR", "alpha3": "IRN", "numeric": "364", "stable_id": "geo_country_ir", "source_code": "IR", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Iran", "localized_names": {"en": "Iran", "vi": "Iran", "ja": "イラン", "de": "Iran", "fr": "Iran"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "IS", "alpha3": "ISL", "numeric": "352", "stable_id": "geo_country_is", "source_code": "IS", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Iceland", "localized_names": {"en": "Iceland", "vi": "Iceland", "ja": "アイスランド", "de": "Island", "fr": "Islande"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "IT", "alpha3": "ITA", "numeric": "380", "stable_id": "geo_country_it", "source_code": "IT", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Italy", "localized_names": {"en": "Italy", "vi": "Italy", "ja": "イタリア", "de": "Italien", "fr": "Italie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "required", "primary_subdivision_kind": "province", "advisory_postal_pattern": "^\\d{5}$", "has_iso3166_2_subdivisions": true},
  {"alpha2": "JE", "alpha3": "JEY", "numeric": "832", "stable_id": "geo_country_je", "source_code": "JE", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Jersey", "localized_names": {"en": "Jersey", "vi": "Jersey", "ja": "ジャージー", "de": "Jersey", "fr": "Jersey"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "JM", "alpha3": "JAM", "numeric": "388", "stable_id": "geo_country_jm", "source_code": "JM", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Jamaica", "localized_names": {"en": "Jamaica", "vi": "Jamaica", "ja": "ジャマイカ", "de": "Jamaika", "fr": "Jamaïque"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "parish", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "JO", "alpha3": "JOR", "numeric": "400", "stable_id": "geo_country_jo", "source_code": "JO", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Jordan", "localized_names": {"en": "Jordan", "vi": "Jordan", "ja": "ヨルダン", "de": "Jordanien", "fr": "Jordanie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "JP", "alpha3": "JPN", "numeric": "392", "stable_id": "geo_country_jp", "source_code": "JP", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Japan", "localized_names": {"en": "Japan", "vi": "Nhật Bản", "ja": "日本", "de": "Japan", "fr": "Japon"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "required", "primary_subdivision_kind": "prefecture", "advisory_postal_pattern": "^\\d{3}-?\\d{4}$", "has_iso3166_2_subdivisions": true},
  {"alpha2": "KE", "alpha3": "KEN", "numeric": "404", "stable_id": "geo_country_ke", "source_code": "KE", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Kenya", "localized_names": {"en": "Kenya", "vi": "Kenya", "ja": "ケニア", "de": "Kenia", "fr": "Kenya"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "KG", "alpha3": "KGZ", "numeric": "417", "stable_id": "geo_country_kg", "source_code": "KG", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Kyrgyzstan", "localized_names": {"en": "Kyrgyzstan", "vi": "Kyrgyzstan", "ja": "キルギス", "de": "Kirgisistan", "fr": "Kirghizstan"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "KH", "alpha3": "KHM", "numeric": "116", "stable_id": "geo_country_kh", "source_code": "KH", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Cambodia", "localized_names": {"en": "Cambodia", "vi": "Campuchia", "ja": "カンボジア", "de": "Kambodscha", "fr": "Cambodge"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "KI", "alpha3": "KIR", "numeric": "296", "stable_id": "geo_country_ki", "source_code": "KI", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Kiribati", "localized_names": {"en": "Kiribati", "vi": "Kiribati", "ja": "キリバス", "de": "Kiribati", "fr": "Kiribati"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "KM", "alpha3": "COM", "numeric": "174", "stable_id": "geo_country_km", "source_code": "KM", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Comoros", "localized_names": {"en": "Comoros", "vi": "Comoros", "ja": "コモロ", "de": "Komoren", "fr": "Comores"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "KN", "alpha3": "KNA", "numeric": "659", "stable_id": "geo_country_kn", "source_code": "KN", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "St. Kitts & Nevis", "localized_names": {"en": "St. Kitts & Nevis", "vi": "St. Kitts và Nevis", "ja": "セントクリストファー・ネーヴィス", "de": "St. Kitts und Nevis", "fr": "Saint-Christophe-et-Niévès"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "KP", "alpha3": "PRK", "numeric": "408", "stable_id": "geo_country_kp", "source_code": "KP", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "North Korea", "localized_names": {"en": "North Korea", "vi": "Triều Tiên", "ja": "北朝鮮", "de": "Nordkorea", "fr": "Corée du Nord"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "KR", "alpha3": "KOR", "numeric": "410", "stable_id": "geo_country_kr", "source_code": "KR", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "South Korea", "localized_names": {"en": "South Korea", "vi": "Hàn Quốc", "ja": "韓国", "de": "Südkorea", "fr": "Corée du Sud"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "required", "primary_subdivision_kind": "province", "advisory_postal_pattern": "^\\d{5}$", "has_iso3166_2_subdivisions": true},
  {"alpha2": "KW", "alpha3": "KWT", "numeric": "414", "stable_id": "geo_country_kw", "source_code": "KW", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Kuwait", "localized_names": {"en": "Kuwait", "vi": "Kuwait", "ja": "クウェート", "de": "Kuwait", "fr": "Koweït"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "KY", "alpha3": "CYM", "numeric": "136", "stable_id": "geo_country_ky", "source_code": "KY", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Cayman Islands", "localized_names": {"en": "Cayman Islands", "vi": "Quần đảo Cayman", "ja": "ケイマン諸島", "de": "Kaimaninseln", "fr": "Îles Caïmans"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "KZ", "alpha3": "KAZ", "numeric": "398", "stable_id": "geo_country_kz", "source_code": "KZ", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Kazakhstan", "localized_names": {"en": "Kazakhstan", "vi": "Kazakhstan", "ja": "カザフスタン", "de": "Kasachstan", "fr": "Kazakhstan"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "LA", "alpha3": "LAO", "numeric": "418", "stable_id": "geo_country_la", "source_code": "LA", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Laos", "localized_names": {"en": "Laos", "vi": "Lào", "ja": "ラオス", "de": "Laos", "fr": "Laos"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "LB", "alpha3": "LBN", "numeric": "422", "stable_id": "geo_country_lb", "source_code": "LB", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Lebanon", "localized_names": {"en": "Lebanon", "vi": "Li-băng", "ja": "レバノン", "de": "Libanon", "fr": "Liban"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "LC", "alpha3": "LCA", "numeric": "662", "stable_id": "geo_country_lc", "source_code": "LC", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "St. Lucia", "localized_names": {"en": "St. Lucia", "vi": "St. Lucia", "ja": "セントルシア", "de": "St. Lucia", "fr": "Sainte-Lucie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "LI", "alpha3": "LIE", "numeric": "438", "stable_id": "geo_country_li", "source_code": "LI", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Liechtenstein", "localized_names": {"en": "Liechtenstein", "vi": "Liechtenstein", "ja": "リヒテンシュタイン", "de": "Liechtenstein", "fr": "Liechtenstein"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "LK", "alpha3": "LKA", "numeric": "144", "stable_id": "geo_country_lk", "source_code": "LK", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Sri Lanka", "localized_names": {"en": "Sri Lanka", "vi": "Sri Lanka", "ja": "スリランカ", "de": "Sri Lanka", "fr": "Sri Lanka"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "LR", "alpha3": "LBR", "numeric": "430", "stable_id": "geo_country_lr", "source_code": "LR", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Liberia", "localized_names": {"en": "Liberia", "vi": "Liberia", "ja": "リベリア", "de": "Liberia", "fr": "Liberia"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "LS", "alpha3": "LSO", "numeric": "426", "stable_id": "geo_country_ls", "source_code": "LS", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Lesotho", "localized_names": {"en": "Lesotho", "vi": "Lesotho", "ja": "レソト", "de": "Lesotho", "fr": "Lesotho"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "LT", "alpha3": "LTU", "numeric": "440", "stable_id": "geo_country_lt", "source_code": "LT", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Lithuania", "localized_names": {"en": "Lithuania", "vi": "Litva", "ja": "リトアニア", "de": "Litauen", "fr": "Lituanie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "LU", "alpha3": "LUX", "numeric": "442", "stable_id": "geo_country_lu", "source_code": "LU", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Luxembourg", "localized_names": {"en": "Luxembourg", "vi": "Luxembourg", "ja": "ルクセンブルク", "de": "Luxemburg", "fr": "Luxembourg"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "LV", "alpha3": "LVA", "numeric": "428", "stable_id": "geo_country_lv", "source_code": "LV", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Latvia", "localized_names": {"en": "Latvia", "vi": "Latvia", "ja": "ラトビア", "de": "Lettland", "fr": "Lettonie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "LY", "alpha3": "LBY", "numeric": "434", "stable_id": "geo_country_ly", "source_code": "LY", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Libya", "localized_names": {"en": "Libya", "vi": "Libya", "ja": "リビア", "de": "Libyen", "fr": "Libye"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "MA", "alpha3": "MAR", "numeric": "504", "stable_id": "geo_country_ma", "source_code": "MA", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Morocco", "localized_names": {"en": "Morocco", "vi": "Ma-rốc", "ja": "モロッコ", "de": "Marokko", "fr": "Maroc"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "MC", "alpha3": "MCO", "numeric": "492", "stable_id": "geo_country_mc", "source_code": "MC", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Monaco", "localized_names": {"en": "Monaco", "vi": "Monaco", "ja": "モナコ", "de": "Monaco", "fr": "Monaco"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "commune", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "MD", "alpha3": "MDA", "numeric": "498", "stable_id": "geo_country_md", "source_code": "MD", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Moldova", "localized_names": {"en": "Moldova", "vi": "Moldova", "ja": "モルドバ", "de": "Republik Moldau", "fr": "Moldavie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "ME", "alpha3": "MNE", "numeric": "499", "stable_id": "geo_country_me", "source_code": "ME", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Montenegro", "localized_names": {"en": "Montenegro", "vi": "Montenegro", "ja": "モンテネグロ", "de": "Montenegro", "fr": "Monténégro"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "MF", "alpha3": "MAF", "numeric": "663", "stable_id": "geo_country_mf", "source_code": "MF", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "St. Martin", "localized_names": {"en": "St. Martin", "vi": "St. Martin", "ja": "サン・マルタン", "de": "St. Martin", "fr": "Saint-Martin"}, "entity_type": "constituent_or_overseas_part", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "MG", "alpha3": "MDG", "numeric": "450", "stable_id": "geo_country_mg", "source_code": "MG", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Madagascar", "localized_names": {"en": "Madagascar", "vi": "Madagascar", "ja": "マダガスカル", "de": "Madagaskar", "fr": "Madagascar"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "MH", "alpha3": "MHL", "numeric": "584", "stable_id": "geo_country_mh", "source_code": "MH", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Marshall Islands", "localized_names": {"en": "Marshall Islands", "vi": "Quần đảo Marshall", "ja": "マーシャル諸島", "de": "Marshallinseln", "fr": "Îles Marshall"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "MK", "alpha3": "MKD", "numeric": "807", "stable_id": "geo_country_mk", "source_code": "MK", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "North Macedonia", "localized_names": {"en": "North Macedonia", "vi": "Bắc Macedonia", "ja": "北マケドニア", "de": "Nordmazedonien", "fr": "Macédoine du Nord"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "ML", "alpha3": "MLI", "numeric": "466", "stable_id": "geo_country_ml", "source_code": "ML", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Mali", "localized_names": {"en": "Mali", "vi": "Mali", "ja": "マリ", "de": "Mali", "fr": "Mali"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "MM", "alpha3": "MMR", "numeric": "104", "stable_id": "geo_country_mm", "source_code": "MM", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Myanmar (Burma)", "localized_names": {"en": "Myanmar (Burma)", "vi": "Myanmar (Miến Điện)", "ja": "ミャンマー (ビルマ)", "de": "Myanmar", "fr": "Myanmar (Birmanie)"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "MN", "alpha3": "MNG", "numeric": "496", "stable_id": "geo_country_mn", "source_code": "MN", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Mongolia", "localized_names": {"en": "Mongolia", "vi": "Mông Cổ", "ja": "モンゴル", "de": "Mongolei", "fr": "Mongolie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "MO", "alpha3": "MAC", "numeric": "446", "stable_id": "geo_country_mo", "source_code": "MO", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Macao SAR China", "localized_names": {"en": "Macao SAR China", "vi": "Đặc khu Hành chính Macao, Trung Quốc", "ja": "中華人民共和国マカオ特別行政区", "de": "Sonderverwaltungsregion Macau", "fr": "R.A.S. chinoise de Macao"}, "entity_type": "special_administrative_region", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "MP", "alpha3": "MNP", "numeric": "580", "stable_id": "geo_country_mp", "source_code": "MP", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Northern Mariana Islands", "localized_names": {"en": "Northern Mariana Islands", "vi": "Quần đảo Bắc Mariana", "ja": "北マリアナ諸島", "de": "Nördliche Marianen", "fr": "Îles Mariannes du Nord"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "MQ", "alpha3": "MTQ", "numeric": "474", "stable_id": "geo_country_mq", "source_code": "MQ", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Martinique", "localized_names": {"en": "Martinique", "vi": "Martinique", "ja": "マルティニーク", "de": "Martinique", "fr": "Martinique"}, "entity_type": "constituent_or_overseas_part", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "MR", "alpha3": "MRT", "numeric": "478", "stable_id": "geo_country_mr", "source_code": "MR", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Mauritania", "localized_names": {"en": "Mauritania", "vi": "Mauritania", "ja": "モーリタニア", "de": "Mauretanien", "fr": "Mauritanie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "MS", "alpha3": "MSR", "numeric": "500", "stable_id": "geo_country_ms", "source_code": "MS", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Montserrat", "localized_names": {"en": "Montserrat", "vi": "Montserrat", "ja": "モントセラト", "de": "Montserrat", "fr": "Montserrat"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "MT", "alpha3": "MLT", "numeric": "470", "stable_id": "geo_country_mt", "source_code": "MT", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Malta", "localized_names": {"en": "Malta", "vi": "Malta", "ja": "マルタ", "de": "Malta", "fr": "Malte"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "MU", "alpha3": "MUS", "numeric": "480", "stable_id": "geo_country_mu", "source_code": "MU", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Mauritius", "localized_names": {"en": "Mauritius", "vi": "Mauritius", "ja": "モーリシャス", "de": "Mauritius", "fr": "Maurice"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "MV", "alpha3": "MDV", "numeric": "462", "stable_id": "geo_country_mv", "source_code": "MV", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Maldives", "localized_names": {"en": "Maldives", "vi": "Maldives", "ja": "モルディブ", "de": "Malediven", "fr": "Maldives"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "MW", "alpha3": "MWI", "numeric": "454", "stable_id": "geo_country_mw", "source_code": "MW", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Malawi", "localized_names": {"en": "Malawi", "vi": "Malawi", "ja": "マラウイ", "de": "Malawi", "fr": "Malawi"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "MX", "alpha3": "MEX", "numeric": "484", "stable_id": "geo_country_mx", "source_code": "MX", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Mexico", "localized_names": {"en": "Mexico", "vi": "Mexico", "ja": "メキシコ", "de": "Mexiko", "fr": "Mexique"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "required", "primary_subdivision_kind": "state", "advisory_postal_pattern": "^\\d{5}$", "has_iso3166_2_subdivisions": true},
  {"alpha2": "MY", "alpha3": "MYS", "numeric": "458", "stable_id": "geo_country_my", "source_code": "MY", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Malaysia", "localized_names": {"en": "Malaysia", "vi": "Malaysia", "ja": "マレーシア", "de": "Malaysia", "fr": "Malaisie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "required", "primary_subdivision_kind": "state", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "MZ", "alpha3": "MOZ", "numeric": "508", "stable_id": "geo_country_mz", "source_code": "MZ", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Mozambique", "localized_names": {"en": "Mozambique", "vi": "Mozambique", "ja": "モザンビーク", "de": "Mosambik", "fr": "Mozambique"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "NA", "alpha3": "NAM", "numeric": "516", "stable_id": "geo_country_na", "source_code": "NA", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Namibia", "localized_names": {"en": "Namibia", "vi": "Namibia", "ja": "ナミビア", "de": "Namibia", "fr": "Namibie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "NC", "alpha3": "NCL", "numeric": "540", "stable_id": "geo_country_nc", "source_code": "NC", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "New Caledonia", "localized_names": {"en": "New Caledonia", "vi": "New Caledonia", "ja": "ニューカレドニア", "de": "Neukaledonien", "fr": "Nouvelle-Calédonie"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "NE", "alpha3": "NER", "numeric": "562", "stable_id": "geo_country_ne", "source_code": "NE", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Niger", "localized_names": {"en": "Niger", "vi": "Niger", "ja": "ニジェール", "de": "Niger", "fr": "Niger"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "NF", "alpha3": "NFK", "numeric": "574", "stable_id": "geo_country_nf", "source_code": "NF", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Norfolk Island", "localized_names": {"en": "Norfolk Island", "vi": "Đảo Norfolk", "ja": "ノーフォーク島", "de": "Norfolkinsel", "fr": "Île Norfolk"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "NG", "alpha3": "NGA", "numeric": "566", "stable_id": "geo_country_ng", "source_code": "NG", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Nigeria", "localized_names": {"en": "Nigeria", "vi": "Nigeria", "ja": "ナイジェリア", "de": "Nigeria", "fr": "Nigeria"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "required", "primary_subdivision_kind": "state", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "NI", "alpha3": "NIC", "numeric": "558", "stable_id": "geo_country_ni", "source_code": "NI", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Nicaragua", "localized_names": {"en": "Nicaragua", "vi": "Nicaragua", "ja": "ニカラグア", "de": "Nicaragua", "fr": "Nicaragua"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "NL", "alpha3": "NLD", "numeric": "528", "stable_id": "geo_country_nl", "source_code": "NL", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Netherlands", "localized_names": {"en": "Netherlands", "vi": "Hà Lan", "ja": "オランダ", "de": "Niederlande", "fr": "Pays-Bas"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "province", "advisory_postal_pattern": "^\\d{4}\\s?[A-Z]{2}$", "has_iso3166_2_subdivisions": true},
  {"alpha2": "NO", "alpha3": "NOR", "numeric": "578", "stable_id": "geo_country_no", "source_code": "NO", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Norway", "localized_names": {"en": "Norway", "vi": "Na Uy", "ja": "ノルウェー", "de": "Norwegen", "fr": "Norvège"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "county", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "NP", "alpha3": "NPL", "numeric": "524", "stable_id": "geo_country_np", "source_code": "NP", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Nepal", "localized_names": {"en": "Nepal", "vi": "Nepal", "ja": "ネパール", "de": "Nepal", "fr": "Népal"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "NR", "alpha3": "NRU", "numeric": "520", "stable_id": "geo_country_nr", "source_code": "NR", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Nauru", "localized_names": {"en": "Nauru", "vi": "Nauru", "ja": "ナウル", "de": "Nauru", "fr": "Nauru"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "NU", "alpha3": "NIU", "numeric": "570", "stable_id": "geo_country_nu", "source_code": "NU", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Niue", "localized_names": {"en": "Niue", "vi": "Niue", "ja": "ニウエ", "de": "Niue", "fr": "Niue"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "NZ", "alpha3": "NZL", "numeric": "554", "stable_id": "geo_country_nz", "source_code": "NZ", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "New Zealand", "localized_names": {"en": "New Zealand", "vi": "New Zealand", "ja": "ニュージーランド", "de": "Neuseeland", "fr": "Nouvelle-Zélande"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": "^\\d{4}$", "has_iso3166_2_subdivisions": true},
  {"alpha2": "OM", "alpha3": "OMN", "numeric": "512", "stable_id": "geo_country_om", "source_code": "OM", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Oman", "localized_names": {"en": "Oman", "vi": "Oman", "ja": "オマーン", "de": "Oman", "fr": "Oman"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "PA", "alpha3": "PAN", "numeric": "591", "stable_id": "geo_country_pa", "source_code": "PA", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Panama", "localized_names": {"en": "Panama", "vi": "Panama", "ja": "パナマ", "de": "Panama", "fr": "Panama"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "PE", "alpha3": "PER", "numeric": "604", "stable_id": "geo_country_pe", "source_code": "PE", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Peru", "localized_names": {"en": "Peru", "vi": "Peru", "ja": "ペルー", "de": "Peru", "fr": "Pérou"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "PF", "alpha3": "PYF", "numeric": "258", "stable_id": "geo_country_pf", "source_code": "PF", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "French Polynesia", "localized_names": {"en": "French Polynesia", "vi": "Polynesia thuộc Pháp", "ja": "仏領ポリネシア", "de": "Französisch-Polynesien", "fr": "Polynésie française"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "PG", "alpha3": "PNG", "numeric": "598", "stable_id": "geo_country_pg", "source_code": "PG", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Papua New Guinea", "localized_names": {"en": "Papua New Guinea", "vi": "Papua New Guinea", "ja": "パプアニューギニア", "de": "Papua-Neuguinea", "fr": "Papouasie-Nouvelle-Guinée"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "PH", "alpha3": "PHL", "numeric": "608", "stable_id": "geo_country_ph", "source_code": "PH", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Philippines", "localized_names": {"en": "Philippines", "vi": "Philippines", "ja": "フィリピン", "de": "Philippinen", "fr": "Philippines"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "province", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "PK", "alpha3": "PAK", "numeric": "586", "stable_id": "geo_country_pk", "source_code": "PK", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Pakistan", "localized_names": {"en": "Pakistan", "vi": "Pakistan", "ja": "パキスタン", "de": "Pakistan", "fr": "Pakistan"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "PL", "alpha3": "POL", "numeric": "616", "stable_id": "geo_country_pl", "source_code": "PL", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Poland", "localized_names": {"en": "Poland", "vi": "Ba Lan", "ja": "ポーランド", "de": "Polen", "fr": "Pologne"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "province", "advisory_postal_pattern": "^\\d{2}-\\d{3}$", "has_iso3166_2_subdivisions": true},
  {"alpha2": "PM", "alpha3": "SPM", "numeric": "666", "stable_id": "geo_country_pm", "source_code": "PM", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "St. Pierre & Miquelon", "localized_names": {"en": "St. Pierre & Miquelon", "vi": "Saint Pierre và Miquelon", "ja": "サンピエール島・ミクロン島", "de": "St. Pierre und Miquelon", "fr": "Saint-Pierre-et-Miquelon"}, "entity_type": "constituent_or_overseas_part", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "PN", "alpha3": "PCN", "numeric": "612", "stable_id": "geo_country_pn", "source_code": "PN", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Pitcairn Islands", "localized_names": {"en": "Pitcairn Islands", "vi": "Quần đảo Pitcairn", "ja": "ピトケアン諸島", "de": "Pitcairninseln", "fr": "Îles Pitcairn"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "PR", "alpha3": "PRI", "numeric": "630", "stable_id": "geo_country_pr", "source_code": "PR", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Puerto Rico", "localized_names": {"en": "Puerto Rico", "vi": "Puerto Rico", "ja": "プエルトリコ", "de": "Puerto Rico", "fr": "Porto Rico"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "PS", "alpha3": "PSE", "numeric": "275", "stable_id": "geo_country_ps", "source_code": "PS", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Palestinian Territories", "localized_names": {"en": "Palestinian Territories", "vi": "Lãnh thổ Palestine", "ja": "パレスチナ自治区", "de": "Palästinensische Autonomiegebiete", "fr": "Territoires palestiniens"}, "entity_type": "other_geographic_entity", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "PT", "alpha3": "PRT", "numeric": "620", "stable_id": "geo_country_pt", "source_code": "PT", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Portugal", "localized_names": {"en": "Portugal", "vi": "Bồ Đào Nha", "ja": "ポルトガル", "de": "Portugal", "fr": "Portugal"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "district", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "PW", "alpha3": "PLW", "numeric": "585", "stable_id": "geo_country_pw", "source_code": "PW", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Palau", "localized_names": {"en": "Palau", "vi": "Palau", "ja": "パラオ", "de": "Palau", "fr": "Palaos"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "PY", "alpha3": "PRY", "numeric": "600", "stable_id": "geo_country_py", "source_code": "PY", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Paraguay", "localized_names": {"en": "Paraguay", "vi": "Paraguay", "ja": "パラグアイ", "de": "Paraguay", "fr": "Paraguay"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "QA", "alpha3": "QAT", "numeric": "634", "stable_id": "geo_country_qa", "source_code": "QA", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Qatar", "localized_names": {"en": "Qatar", "vi": "Qatar", "ja": "カタール", "de": "Katar", "fr": "Qatar"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "RE", "alpha3": "REU", "numeric": "638", "stable_id": "geo_country_re", "source_code": "RE", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Réunion", "localized_names": {"en": "Réunion", "vi": "Réunion", "ja": "レユニオン", "de": "Réunion", "fr": "La Réunion"}, "entity_type": "constituent_or_overseas_part", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "RO", "alpha3": "ROU", "numeric": "642", "stable_id": "geo_country_ro", "source_code": "RO", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Romania", "localized_names": {"en": "Romania", "vi": "Romania", "ja": "ルーマニア", "de": "Rumänien", "fr": "Roumanie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "RS", "alpha3": "SRB", "numeric": "688", "stable_id": "geo_country_rs", "source_code": "RS", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Serbia", "localized_names": {"en": "Serbia", "vi": "Serbia", "ja": "セルビア", "de": "Serbien", "fr": "Serbie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "RU", "alpha3": "RUS", "numeric": "643", "stable_id": "geo_country_ru", "source_code": "RU", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Russia", "localized_names": {"en": "Russia", "vi": "Nga", "ja": "ロシア", "de": "Russland", "fr": "Russie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "RW", "alpha3": "RWA", "numeric": "646", "stable_id": "geo_country_rw", "source_code": "RW", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Rwanda", "localized_names": {"en": "Rwanda", "vi": "Rwanda", "ja": "ルワンダ", "de": "Ruanda", "fr": "Rwanda"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "SA", "alpha3": "SAU", "numeric": "682", "stable_id": "geo_country_sa", "source_code": "SA", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Saudi Arabia", "localized_names": {"en": "Saudi Arabia", "vi": "Ả Rập Xê-út", "ja": "サウジアラビア", "de": "Saudi-Arabien", "fr": "Arabie saoudite"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "SB", "alpha3": "SLB", "numeric": "090", "stable_id": "geo_country_sb", "source_code": "SB", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Solomon Islands", "localized_names": {"en": "Solomon Islands", "vi": "Quần đảo Solomon", "ja": "ソロモン諸島", "de": "Salomonen", "fr": "Îles Salomon"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "SC", "alpha3": "SYC", "numeric": "690", "stable_id": "geo_country_sc", "source_code": "SC", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Seychelles", "localized_names": {"en": "Seychelles", "vi": "Seychelles", "ja": "セーシェル", "de": "Seychellen", "fr": "Seychelles"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "SD", "alpha3": "SDN", "numeric": "729", "stable_id": "geo_country_sd", "source_code": "SD", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Sudan", "localized_names": {"en": "Sudan", "vi": "Sudan", "ja": "スーダン", "de": "Sudan", "fr": "Soudan"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "SE", "alpha3": "SWE", "numeric": "752", "stable_id": "geo_country_se", "source_code": "SE", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Sweden", "localized_names": {"en": "Sweden", "vi": "Thụy Điển", "ja": "スウェーデン", "de": "Schweden", "fr": "Suède"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "county", "advisory_postal_pattern": "^\\d{3}\\s?\\d{2}$", "has_iso3166_2_subdivisions": true},
  {"alpha2": "SG", "alpha3": "SGP", "numeric": "702", "stable_id": "geo_country_sg", "source_code": "SG", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Singapore", "localized_names": {"en": "Singapore", "vi": "Singapore", "ja": "シンガポール", "de": "Singapur", "fr": "Singapour"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "district", "advisory_postal_pattern": "^\\d{6}$", "has_iso3166_2_subdivisions": true},
  {"alpha2": "SH", "alpha3": "SHN", "numeric": "654", "stable_id": "geo_country_sh", "source_code": "SH", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "St. Helena, Ascension & Tristan da Cunha", "localized_names": {"en": "St. Helena, Ascension & Tristan da Cunha", "vi": "St. Helena", "ja": "セントヘレナ", "de": "St. Helena", "fr": "Sainte-Hélène"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "SI", "alpha3": "SVN", "numeric": "705", "stable_id": "geo_country_si", "source_code": "SI", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Slovenia", "localized_names": {"en": "Slovenia", "vi": "Slovenia", "ja": "スロベニア", "de": "Slowenien", "fr": "Slovénie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "SJ", "alpha3": "SJM", "numeric": "744", "stable_id": "geo_country_sj", "source_code": "SJ", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Svalbard & Jan Mayen", "localized_names": {"en": "Svalbard & Jan Mayen", "vi": "Svalbard và Jan Mayen", "ja": "スバールバル諸島・ヤンマイエン島", "de": "Spitzbergen und Jan Mayen", "fr": "Svalbard et Jan Mayen"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "SK", "alpha3": "SVK", "numeric": "703", "stable_id": "geo_country_sk", "source_code": "SK", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Slovakia", "localized_names": {"en": "Slovakia", "vi": "Slovakia", "ja": "スロバキア", "de": "Slowakei", "fr": "Slovaquie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "SL", "alpha3": "SLE", "numeric": "694", "stable_id": "geo_country_sl", "source_code": "SL", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Sierra Leone", "localized_names": {"en": "Sierra Leone", "vi": "Sierra Leone", "ja": "シエラレオネ", "de": "Sierra Leone", "fr": "Sierra Leone"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "SM", "alpha3": "SMR", "numeric": "674", "stable_id": "geo_country_sm", "source_code": "SM", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "San Marino", "localized_names": {"en": "San Marino", "vi": "San Marino", "ja": "サンマリノ", "de": "San Marino", "fr": "Saint-Marin"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "SN", "alpha3": "SEN", "numeric": "686", "stable_id": "geo_country_sn", "source_code": "SN", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Senegal", "localized_names": {"en": "Senegal", "vi": "Senegal", "ja": "セネガル", "de": "Senegal", "fr": "Sénégal"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "SO", "alpha3": "SOM", "numeric": "706", "stable_id": "geo_country_so", "source_code": "SO", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Somalia", "localized_names": {"en": "Somalia", "vi": "Somalia", "ja": "ソマリア", "de": "Somalia", "fr": "Somalie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "SR", "alpha3": "SUR", "numeric": "740", "stable_id": "geo_country_sr", "source_code": "SR", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Suriname", "localized_names": {"en": "Suriname", "vi": "Suriname", "ja": "スリナム", "de": "Suriname", "fr": "Suriname"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "SS", "alpha3": "SSD", "numeric": "728", "stable_id": "geo_country_ss", "source_code": "SS", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "South Sudan", "localized_names": {"en": "South Sudan", "vi": "Nam Sudan", "ja": "南スーダン", "de": "Südsudan", "fr": "Soudan du Sud"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "ST", "alpha3": "STP", "numeric": "678", "stable_id": "geo_country_st", "source_code": "ST", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "São Tomé & Príncipe", "localized_names": {"en": "São Tomé & Príncipe", "vi": "São Tomé và Príncipe", "ja": "サントメ・プリンシペ", "de": "São Tomé und Príncipe", "fr": "Sao Tomé-et-Principe"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "SV", "alpha3": "SLV", "numeric": "222", "stable_id": "geo_country_sv", "source_code": "SV", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "El Salvador", "localized_names": {"en": "El Salvador", "vi": "El Salvador", "ja": "エルサルバドル", "de": "El Salvador", "fr": "Salvador"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "SX", "alpha3": "SXM", "numeric": "534", "stable_id": "geo_country_sx", "source_code": "SX", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Sint Maarten", "localized_names": {"en": "Sint Maarten", "vi": "Sint Maarten", "ja": "シント・マールテン", "de": "Sint Maarten", "fr": "Saint-Martin (partie néerlandaise)"}, "entity_type": "constituent_or_overseas_part", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "SY", "alpha3": "SYR", "numeric": "760", "stable_id": "geo_country_sy", "source_code": "SY", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Syria", "localized_names": {"en": "Syria", "vi": "Syria", "ja": "シリア", "de": "Syrien", "fr": "Syrie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "SZ", "alpha3": "SWZ", "numeric": "748", "stable_id": "geo_country_sz", "source_code": "SZ", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Eswatini", "localized_names": {"en": "Eswatini", "vi": "Eswatini", "ja": "エスワティニ", "de": "Eswatini", "fr": "Eswatini"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "TC", "alpha3": "TCA", "numeric": "796", "stable_id": "geo_country_tc", "source_code": "TC", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Turks & Caicos Islands", "localized_names": {"en": "Turks & Caicos Islands", "vi": "Quần đảo Turks và Caicos", "ja": "タークス・カイコス諸島", "de": "Turks- und Caicosinseln", "fr": "Îles Turques-et-Caïques"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "TD", "alpha3": "TCD", "numeric": "148", "stable_id": "geo_country_td", "source_code": "TD", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Chad", "localized_names": {"en": "Chad", "vi": "Chad", "ja": "チャド", "de": "Tschad", "fr": "Tchad"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "TF", "alpha3": "ATF", "numeric": "260", "stable_id": "geo_country_tf", "source_code": "TF", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "French Southern and Antarctic Lands", "localized_names": {"en": "French Southern and Antarctic Lands", "vi": "Lãnh thổ phía Nam Thuộc Pháp", "ja": "仏領極南諸島", "de": "Französische Süd- und Antarktisgebiete", "fr": "Terres australes françaises"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "TG", "alpha3": "TGO", "numeric": "768", "stable_id": "geo_country_tg", "source_code": "TG", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Togo", "localized_names": {"en": "Togo", "vi": "Togo", "ja": "トーゴ", "de": "Togo", "fr": "Togo"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "TH", "alpha3": "THA", "numeric": "764", "stable_id": "geo_country_th", "source_code": "TH", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Thailand", "localized_names": {"en": "Thailand", "vi": "Thái Lan", "ja": "タイ", "de": "Thailand", "fr": "Thaïlande"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "required", "primary_subdivision_kind": "province", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "TJ", "alpha3": "TJK", "numeric": "762", "stable_id": "geo_country_tj", "source_code": "TJ", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Tajikistan", "localized_names": {"en": "Tajikistan", "vi": "Tajikistan", "ja": "タジキスタン", "de": "Tadschikistan", "fr": "Tadjikistan"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "TK", "alpha3": "TKL", "numeric": "772", "stable_id": "geo_country_tk", "source_code": "TK", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Tokelau", "localized_names": {"en": "Tokelau", "vi": "Tokelau", "ja": "トケラウ", "de": "Tokelau", "fr": "Tokelau"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "TL", "alpha3": "TLS", "numeric": "626", "stable_id": "geo_country_tl", "source_code": "TL", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Timor-Leste", "localized_names": {"en": "Timor-Leste", "vi": "Timor-Leste", "ja": "東ティモール", "de": "Timor-Leste", "fr": "Timor oriental"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "TM", "alpha3": "TKM", "numeric": "795", "stable_id": "geo_country_tm", "source_code": "TM", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Turkmenistan", "localized_names": {"en": "Turkmenistan", "vi": "Turkmenistan", "ja": "トルクメニスタン", "de": "Turkmenistan", "fr": "Turkménistan"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "TN", "alpha3": "TUN", "numeric": "788", "stable_id": "geo_country_tn", "source_code": "TN", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Tunisia", "localized_names": {"en": "Tunisia", "vi": "Tunisia", "ja": "チュニジア", "de": "Tunesien", "fr": "Tunisie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "TO", "alpha3": "TON", "numeric": "776", "stable_id": "geo_country_to", "source_code": "TO", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Tonga", "localized_names": {"en": "Tonga", "vi": "Tonga", "ja": "トンガ", "de": "Tonga", "fr": "Tonga"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "TR", "alpha3": "TUR", "numeric": "792", "stable_id": "geo_country_tr", "source_code": "TR", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Türkiye", "localized_names": {"en": "Türkiye", "vi": "Thổ Nhĩ Kỳ", "ja": "トルコ", "de": "Türkei", "fr": "Turquie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "province", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "TT", "alpha3": "TTO", "numeric": "780", "stable_id": "geo_country_tt", "source_code": "TT", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Trinidad & Tobago", "localized_names": {"en": "Trinidad & Tobago", "vi": "Trinidad và Tobago", "ja": "トリニダード・トバゴ", "de": "Trinidad und Tobago", "fr": "Trinité-et-Tobago"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "TV", "alpha3": "TUV", "numeric": "798", "stable_id": "geo_country_tv", "source_code": "TV", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Tuvalu", "localized_names": {"en": "Tuvalu", "vi": "Tuvalu", "ja": "ツバル", "de": "Tuvalu", "fr": "Tuvalu"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "TW", "alpha3": "TWN", "numeric": "158", "stable_id": "geo_country_tw", "source_code": "TW", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Taiwan", "localized_names": {"en": "Taiwan", "vi": "Đài Loan", "ja": "台湾", "de": "Taiwan", "fr": "Taïwan"}, "entity_type": "other_geographic_entity", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "county", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "TZ", "alpha3": "TZA", "numeric": "834", "stable_id": "geo_country_tz", "source_code": "TZ", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Tanzania", "localized_names": {"en": "Tanzania", "vi": "Tanzania", "ja": "タンザニア", "de": "Tansania", "fr": "Tanzanie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "UA", "alpha3": "UKR", "numeric": "804", "stable_id": "geo_country_ua", "source_code": "UA", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Ukraine", "localized_names": {"en": "Ukraine", "vi": "Ukraina", "ja": "ウクライナ", "de": "Ukraine", "fr": "Ukraine"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "province", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "UG", "alpha3": "UGA", "numeric": "800", "stable_id": "geo_country_ug", "source_code": "UG", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Uganda", "localized_names": {"en": "Uganda", "vi": "Uganda", "ja": "ウガンダ", "de": "Uganda", "fr": "Ouganda"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "UM", "alpha3": "UMI", "numeric": "581", "stable_id": "geo_country_um", "source_code": "UM", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "U.S. Outlying Islands", "localized_names": {"en": "U.S. Outlying Islands", "vi": "Các tiểu đảo xa của Hoa Kỳ", "ja": "合衆国領有小離島", "de": "Amerikanische Überseeinseln", "fr": "Îles mineures éloignées des États-Unis"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "US", "alpha3": "USA", "numeric": "840", "stable_id": "geo_country_us", "source_code": "US", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "United States", "localized_names": {"en": "United States", "vi": "Hoa Kỳ", "ja": "アメリカ合衆国", "de": "Vereinigte Staaten", "fr": "États-Unis"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "required", "primary_subdivision_kind": "state", "advisory_postal_pattern": "^\\d{5}(?:-\\d{4})?$", "has_iso3166_2_subdivisions": true},
  {"alpha2": "UY", "alpha3": "URY", "numeric": "858", "stable_id": "geo_country_uy", "source_code": "UY", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Uruguay", "localized_names": {"en": "Uruguay", "vi": "Uruguay", "ja": "ウルグアイ", "de": "Uruguay", "fr": "Uruguay"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "UZ", "alpha3": "UZB", "numeric": "860", "stable_id": "geo_country_uz", "source_code": "UZ", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Uzbekistan", "localized_names": {"en": "Uzbekistan", "vi": "Uzbekistan", "ja": "ウズベキスタン", "de": "Usbekistan", "fr": "Ouzbékistan"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "VA", "alpha3": "VAT", "numeric": "336", "stable_id": "geo_country_va", "source_code": "VA", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Vatican City", "localized_names": {"en": "Vatican City", "vi": "Thành Vatican", "ja": "バチカン市国", "de": "Vatikanstadt", "fr": "État de la Cité du Vatican"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "VC", "alpha3": "VCT", "numeric": "670", "stable_id": "geo_country_vc", "source_code": "VC", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "St. Vincent & Grenadines", "localized_names": {"en": "St. Vincent & Grenadines", "vi": "St. Vincent và Grenadines", "ja": "セントビンセント及びグレナディーン諸島", "de": "St. Vincent und die Grenadinen", "fr": "Saint-Vincent-et-les Grenadines"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "VE", "alpha3": "VEN", "numeric": "862", "stable_id": "geo_country_ve", "source_code": "VE", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Venezuela", "localized_names": {"en": "Venezuela", "vi": "Venezuela", "ja": "ベネズエラ", "de": "Venezuela", "fr": "Venezuela"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "VG", "alpha3": "VGB", "numeric": "092", "stable_id": "geo_country_vg", "source_code": "VG", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "British Virgin Islands", "localized_names": {"en": "British Virgin Islands", "vi": "Quần đảo Virgin thuộc Anh", "ja": "英領ヴァージン諸島", "de": "Britische Jungferninseln", "fr": "Îles Vierges britanniques"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "VI", "alpha3": "VIR", "numeric": "850", "stable_id": "geo_country_vi", "source_code": "VI", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "U.S. Virgin Islands", "localized_names": {"en": "U.S. Virgin Islands", "vi": "Quần đảo Virgin thuộc Hoa Kỳ", "ja": "米領ヴァージン諸島", "de": "Amerikanische Jungferninseln", "fr": "Îles Vierges des États-Unis"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "VN", "alpha3": "VNM", "numeric": "704", "stable_id": "geo_country_vn", "source_code": "VN", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Vietnam", "localized_names": {"en": "Vietnam", "vi": "Việt Nam", "ja": "ベトナム", "de": "Vietnam", "fr": "Viêt Nam"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "required", "primary_subdivision_kind": "province", "advisory_postal_pattern": "^\\d{5,6}$", "has_iso3166_2_subdivisions": true},
  {"alpha2": "VU", "alpha3": "VUT", "numeric": "548", "stable_id": "geo_country_vu", "source_code": "VU", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Vanuatu", "localized_names": {"en": "Vanuatu", "vi": "Vanuatu", "ja": "バヌアツ", "de": "Vanuatu", "fr": "Vanuatu"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "WF", "alpha3": "WLF", "numeric": "876", "stable_id": "geo_country_wf", "source_code": "WF", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Wallis & Futuna", "localized_names": {"en": "Wallis & Futuna", "vi": "Wallis và Futuna", "ja": "ウォリス・フツナ", "de": "Wallis und Futuna", "fr": "Wallis-et-Futuna"}, "entity_type": "dependent_territory", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "WS", "alpha3": "WSM", "numeric": "882", "stable_id": "geo_country_ws", "source_code": "WS", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Samoa", "localized_names": {"en": "Samoa", "vi": "Samoa", "ja": "サモア", "de": "Samoa", "fr": "Samoa"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "optional", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "YE", "alpha3": "YEM", "numeric": "887", "stable_id": "geo_country_ye", "source_code": "YE", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Yemen", "localized_names": {"en": "Yemen", "vi": "Yemen", "ja": "イエメン", "de": "Jemen", "fr": "Yémen"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "YT", "alpha3": "MYT", "numeric": "175", "stable_id": "geo_country_yt", "source_code": "YT", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Mayotte", "localized_names": {"en": "Mayotte", "vi": "Mayotte", "ja": "マヨット", "de": "Mayotte", "fr": "Mayotte"}, "entity_type": "constituent_or_overseas_part", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "not_used", "primary_subdivision_kind": "none", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": false},
  {"alpha2": "ZA", "alpha3": "ZAF", "numeric": "710", "stable_id": "geo_country_za", "source_code": "ZA", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "South Africa", "localized_names": {"en": "South Africa", "vi": "Nam Phi", "ja": "南アフリカ", "de": "Südafrika", "fr": "Afrique du Sud"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "province", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "ZM", "alpha3": "ZMB", "numeric": "894", "stable_id": "geo_country_zm", "source_code": "ZM", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Zambia", "localized_names": {"en": "Zambia", "vi": "Zambia", "ja": "ザンビア", "de": "Sambia", "fr": "Zambie"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "required", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
  {"alpha2": "ZW", "alpha3": "ZWE", "numeric": "716", "stable_id": "geo_country_zw", "source_code": "ZW", "code_provenance": "cldr_49_iso3166_1_derived", "official_name_en": "Zimbabwe", "localized_names": {"en": "Zimbabwe", "vi": "Zimbabwe", "ja": "ジンバブエ", "de": "Simbabwe", "fr": "Zimbabwe"}, "entity_type": "sovereign_state", "lifecycle_status": "officially_assigned", "postal_code_requirement": "not_used", "subdivision_requirement": "optional", "primary_subdivision_kind": "region", "advisory_postal_pattern": null, "has_iso3166_2_subdivisions": true},
] as const;

export const ISO3166_HISTORICAL_AND_SPECIAL: readonly HistoricalCountryMetadata[] = [
  {"alpha2": "AC", "alpha3": "ASC", "numeric": null, "stable_id": "geo_special_ac", "source_code": "AC", "code_provenance": "cldr_49_reserved_or_special", "name_en": "Ascension Island", "lifecycle_status": "exceptionally_reserved", "replacement_codes": []},
  {"alpha2": "AN", "alpha3": "ANT", "numeric": "530", "stable_id": "geo_hist_an", "source_code": "AN", "code_provenance": "cldr_49_withdrawn", "name_en": "Netherlands Antilles (withdrawn)", "lifecycle_status": "withdrawn", "replacement_codes": ["CW", "SX", "BQ"]},
  {"alpha2": "BU", "alpha3": "BUR", "numeric": "104", "stable_id": "geo_hist_bu", "source_code": "BU", "code_provenance": "cldr_49_withdrawn", "name_en": "Burma (withdrawn)", "lifecycle_status": "withdrawn", "replacement_codes": ["MM"]},
  {"alpha2": "CP", "alpha3": "CPT", "numeric": null, "stable_id": "geo_special_cp", "source_code": "CP", "code_provenance": "cldr_49_reserved_or_special", "name_en": "Clipperton Island", "lifecycle_status": "exceptionally_reserved", "replacement_codes": []},
  {"alpha2": "CS", "alpha3": "SCG", "numeric": "891", "stable_id": "geo_hist_cs", "source_code": "CS", "code_provenance": "cldr_49_withdrawn", "name_en": "Serbia and Montenegro (withdrawn)", "lifecycle_status": "withdrawn", "replacement_codes": ["RS", "ME"]},
  {"alpha2": "CT", "alpha3": null, "numeric": null, "stable_id": "geo_hist_ct", "source_code": "CT", "code_provenance": "cldr_49_withdrawn", "name_en": "Canton and Enderbury Islands (withdrawn)", "lifecycle_status": "withdrawn", "replacement_codes": ["KI"]},
  {"alpha2": "DD", "alpha3": "DDR", "numeric": "278", "stable_id": "geo_hist_dd", "source_code": "DD", "code_provenance": "cldr_49_withdrawn", "name_en": "German Democratic Republic (withdrawn)", "lifecycle_status": "withdrawn", "replacement_codes": ["DE"]},
  {"alpha2": "DG", "alpha3": "DGA", "numeric": null, "stable_id": "geo_special_dg", "source_code": "DG", "code_provenance": "cldr_49_reserved_or_special", "name_en": "Diego Garcia", "lifecycle_status": "exceptionally_reserved", "replacement_codes": []},
  {"alpha2": "DY", "alpha3": null, "numeric": null, "stable_id": "geo_hist_dy", "source_code": "DY", "code_provenance": "cldr_49_withdrawn", "name_en": "Dahomey (withdrawn)", "lifecycle_status": "withdrawn", "replacement_codes": ["BJ"]},
  {"alpha2": "EA", "alpha3": null, "numeric": null, "stable_id": "geo_special_ea", "source_code": "EA", "code_provenance": "cldr_49_reserved_or_special", "name_en": "Ceuta & Melilla", "lifecycle_status": "exceptionally_reserved", "replacement_codes": []},
  {"alpha2": "EU", "alpha3": "QUU", "numeric": "967", "stable_id": "geo_special_eu", "source_code": "EU", "code_provenance": "cldr_49_reserved_or_special", "name_en": "European Union", "lifecycle_status": "exceptionally_reserved", "replacement_codes": []},
  {"alpha2": "EZ", "alpha3": null, "numeric": null, "stable_id": "geo_special_ez", "source_code": "EZ", "code_provenance": "cldr_49_reserved_or_special", "name_en": "Eurozone", "lifecycle_status": "exceptionally_reserved", "replacement_codes": []},
  {"alpha2": "FQ", "alpha3": null, "numeric": null, "stable_id": "geo_hist_fq", "source_code": "FQ", "code_provenance": "cldr_49_withdrawn", "name_en": "French Southern and Antarctic Territories (withdrawn)", "lifecycle_status": "withdrawn", "replacement_codes": ["AQ", "TF"]},
  {"alpha2": "FX", "alpha3": "FXX", "numeric": "249", "stable_id": "geo_hist_fx", "source_code": "FX", "code_provenance": "cldr_49_withdrawn", "name_en": "France, Metropolitan (withdrawn)", "lifecycle_status": "withdrawn", "replacement_codes": ["FR"]},
  {"alpha2": "HV", "alpha3": null, "numeric": null, "stable_id": "geo_hist_hv", "source_code": "HV", "code_provenance": "cldr_49_withdrawn", "name_en": "Upper Volta (withdrawn)", "lifecycle_status": "withdrawn", "replacement_codes": ["BF"]},
  {"alpha2": "IC", "alpha3": null, "numeric": null, "stable_id": "geo_special_ic", "source_code": "IC", "code_provenance": "cldr_49_reserved_or_special", "name_en": "Canary Islands", "lifecycle_status": "exceptionally_reserved", "replacement_codes": []},
  {"alpha2": "JT", "alpha3": null, "numeric": null, "stable_id": "geo_hist_jt", "source_code": "JT", "code_provenance": "cldr_49_withdrawn", "name_en": "Johnston Island (withdrawn)", "lifecycle_status": "withdrawn", "replacement_codes": ["UM"]},
  {"alpha2": "MI", "alpha3": null, "numeric": null, "stable_id": "geo_hist_mi", "source_code": "MI", "code_provenance": "cldr_49_withdrawn", "name_en": "Midway Islands (withdrawn)", "lifecycle_status": "withdrawn", "replacement_codes": ["UM"]},
  {"alpha2": "NH", "alpha3": null, "numeric": null, "stable_id": "geo_hist_nh", "source_code": "NH", "code_provenance": "cldr_49_withdrawn", "name_en": "New Hebrides (withdrawn)", "lifecycle_status": "withdrawn", "replacement_codes": ["VU"]},
  {"alpha2": "NQ", "alpha3": null, "numeric": null, "stable_id": "geo_hist_nq", "source_code": "NQ", "code_provenance": "cldr_49_withdrawn", "name_en": "Dronning Maud Land (withdrawn)", "lifecycle_status": "withdrawn", "replacement_codes": ["AQ"]},
  {"alpha2": "NT", "alpha3": "NTZ", "numeric": "536", "stable_id": "geo_hist_nt", "source_code": "NT", "code_provenance": "cldr_49_withdrawn", "name_en": "Neutral Zone (withdrawn)", "lifecycle_status": "withdrawn", "replacement_codes": ["SA", "IQ"]},
  {"alpha2": "PC", "alpha3": null, "numeric": null, "stable_id": "geo_hist_pc", "source_code": "PC", "code_provenance": "cldr_49_withdrawn", "name_en": "Pacific Islands Trust Territory (withdrawn)", "lifecycle_status": "withdrawn", "replacement_codes": ["FM", "MH", "MP", "PW"]},
  {"alpha2": "PU", "alpha3": null, "numeric": null, "stable_id": "geo_hist_pu", "source_code": "PU", "code_provenance": "cldr_49_withdrawn", "name_en": "U.S. Miscellaneous Pacific Islands (withdrawn)", "lifecycle_status": "withdrawn", "replacement_codes": ["UM"]},
  {"alpha2": "PZ", "alpha3": null, "numeric": null, "stable_id": "geo_hist_pz", "source_code": "PZ", "code_provenance": "cldr_49_withdrawn", "name_en": "Panama Canal Zone (withdrawn)", "lifecycle_status": "withdrawn", "replacement_codes": ["PA"]},
  {"alpha2": "QU", "alpha3": "QUU", "numeric": "967", "stable_id": "geo_hist_qu", "source_code": "QU", "code_provenance": "cldr_49_deprecated_alias", "name_en": "European Union (deprecated alias)", "lifecycle_status": "deprecated_alias", "replacement_codes": ["EU"]},
  {"alpha2": "RH", "alpha3": null, "numeric": null, "stable_id": "geo_hist_rh", "source_code": "RH", "code_provenance": "cldr_49_withdrawn", "name_en": "Southern Rhodesia (withdrawn)", "lifecycle_status": "withdrawn", "replacement_codes": ["ZW"]},
  {"alpha2": "SU", "alpha3": "SUN", "numeric": "810", "stable_id": "geo_hist_su", "source_code": "SU", "code_provenance": "cldr_49_withdrawn", "name_en": "USSR (withdrawn)", "lifecycle_status": "withdrawn", "replacement_codes": ["RU", "AM", "AZ", "BY", "EE", "GE", "KZ", "KG", "LV", "LT", "MD", "TJ", "TM", "UA", "UZ"]},
  {"alpha2": "TA", "alpha3": "TAA", "numeric": null, "stable_id": "geo_special_ta", "source_code": "TA", "code_provenance": "cldr_49_reserved_or_special", "name_en": "Tristan da Cunha", "lifecycle_status": "exceptionally_reserved", "replacement_codes": []},
  {"alpha2": "TP", "alpha3": "TMP", "numeric": "626", "stable_id": "geo_hist_tp", "source_code": "TP", "code_provenance": "cldr_49_withdrawn", "name_en": "East Timor (withdrawn)", "lifecycle_status": "withdrawn", "replacement_codes": ["TL"]},
  {"alpha2": "UK", "alpha3": null, "numeric": null, "stable_id": "geo_hist_uk", "source_code": "UK", "code_provenance": "cldr_49_deprecated_alias", "name_en": "United Kingdom (non-ISO alias for GB)", "lifecycle_status": "deprecated_alias", "replacement_codes": ["GB"]},
  {"alpha2": "VD", "alpha3": null, "numeric": null, "stable_id": "geo_hist_vd", "source_code": "VD", "code_provenance": "cldr_49_withdrawn", "name_en": "Viet-Nam, Democratic Republic of (withdrawn)", "lifecycle_status": "withdrawn", "replacement_codes": ["VN"]},
  {"alpha2": "WK", "alpha3": null, "numeric": null, "stable_id": "geo_hist_wk", "source_code": "WK", "code_provenance": "cldr_49_withdrawn", "name_en": "Wake Island (withdrawn)", "lifecycle_status": "withdrawn", "replacement_codes": ["UM"]},
  {"alpha2": "XK", "alpha3": "XKK", "numeric": "983", "stable_id": "geo_special_xk", "source_code": "XK", "code_provenance": "cldr_49_reserved_or_special", "name_en": "Kosovo", "lifecycle_status": "user_assigned", "replacement_codes": []},
  {"alpha2": "YD", "alpha3": "YMD", "numeric": "720", "stable_id": "geo_hist_yd", "source_code": "YD", "code_provenance": "cldr_49_withdrawn", "name_en": "Yemen, Democratic (withdrawn)", "lifecycle_status": "withdrawn", "replacement_codes": ["YE"]},
  {"alpha2": "YU", "alpha3": "YUG", "numeric": "891", "stable_id": "geo_hist_yu", "source_code": "YU", "code_provenance": "cldr_49_withdrawn", "name_en": "Yugoslavia (withdrawn)", "lifecycle_status": "withdrawn", "replacement_codes": ["RS", "ME"]},
  {"alpha2": "ZR", "alpha3": "ZAR", "numeric": "180", "stable_id": "geo_hist_zr", "source_code": "ZR", "code_provenance": "cldr_49_withdrawn", "name_en": "Zaire (withdrawn)", "lifecycle_status": "withdrawn", "replacement_codes": ["CD"]},
  {"alpha2": "ZZ", "alpha3": "ZZZ", "numeric": "999", "stable_id": "geo_special_zz", "source_code": "ZZ", "code_provenance": "cldr_49_reserved_or_special", "name_en": "Unknown Region", "lifecycle_status": "user_assigned", "replacement_codes": []},
] as const;
// === END GENERATED ISO 3166 REGISTRY ===

export const ISO3166_COUNTRY_MAP: Readonly<Record<string, CountryMetadata>> = Object.fromEntries(
  ISO3166_COUNTRIES.map((entry) => [entry.alpha2, entry])
);

export const ISO3166_HISTORICAL_MAP: Readonly<Record<string, HistoricalCountryMetadata>> = Object.fromEntries(
  ISO3166_HISTORICAL_AND_SPECIAL.map((entry) => [entry.alpha2, entry])
);

export const OFFICIALLY_ASSIGNED_COUNTRY_COUNT = 249 as const;

export type GeographyErrorCode =
  | 'INVALID_COUNTRY_CODE'
  | 'WITHDRAWN_COUNTRY_CODE'
  | 'NON_ISO_TERRITORY_CODE';

export class GeographyValidationError extends Error {
  public readonly code: GeographyErrorCode;

  constructor(code: GeographyErrorCode, message: string) {
    super(`${code}: ${message}`);
    this.name = 'GeographyValidationError';
    this.code = code;
  }
}

export function lookupCountry(alpha2: string): CountryMetadata | undefined {
  return ISO3166_COUNTRY_MAP[alpha2];
}

export function isValidIso3166CountryCode(code: string): boolean {
  return Object.prototype.hasOwnProperty.call(ISO3166_COUNTRY_MAP, code);
}

export function assertValidCountryCode(code: string): CountryMetadata {
  if (typeof code !== 'string' || !/^[A-Z]{2}$/.test(code)) {
    throw new GeographyValidationError(
      'INVALID_COUNTRY_CODE',
      `Country code '${String(code)}' must be a canonical 2-letter uppercase ISO 3166-1 alpha-2 code`
    );
  }
  const active = ISO3166_COUNTRY_MAP[code];
  if (active) {
    return active;
  }
  const hist = ISO3166_HISTORICAL_MAP[code];
  if (hist) {
    if (hist.lifecycle_status === 'withdrawn' || hist.lifecycle_status === 'deprecated_alias') {
      throw new GeographyValidationError(
        'WITHDRAWN_COUNTRY_CODE',
        `Country code '${code}' (${hist.name_en}) is withdrawn or deprecated`
      );
    }
    throw new GeographyValidationError(
      'NON_ISO_TERRITORY_CODE',
      `Geographic code '${code}' (${hist.name_en}) is not an officially assigned ISO 3166-1 alpha-2 code`
    );
  }
  throw new GeographyValidationError(
    'INVALID_COUNTRY_CODE',
    `Unknown ISO 3166-1 alpha-2 country/territory code '${code}'`
  );
}

export function getCountryDisplayName(alpha2: string, locale = 'en'): string {
  const meta = ISO3166_COUNTRY_MAP[alpha2];
  if (!meta) return alpha2;
  const lang = locale.trim().toLowerCase().split(/[-_]/)[0] ?? 'en';
  return meta.localized_names[lang] ?? meta.official_name_en;
}

export type MonetaryErrorCode =
  | 'INVALID_CURRENCY_CODE'
  | 'NON_CANONICAL_CURRENCY_CODE'
  | 'NON_COMMERCE_CURRENCY'
  | 'WITHDRAWN_CURRENCY'
  | 'DEPRECATED_CURRENCY'
  | 'UNSUPPORTED_CURRENCY'
  | 'INVALID_MONETARY_AMOUNT'
  | 'INVALID_MONETARY_PRECISION'
  | 'NEGATIVE_MONETARY_AMOUNT'
  | 'CURRENCY_MISMATCH'
  | 'ARITHMETIC_OVERFLOW';

export class MonetaryValidationError extends Error {
  public readonly code: MonetaryErrorCode;

  constructor(code: MonetaryErrorCode, message: string) {
    super(`${code}: ${message}`);
    this.name = 'MonetaryValidationError';
    this.code = code;
  }
}

export interface SignedMoney {
  readonly amount_minor: number;
  readonly currency: CurrencyCode;
}

const CANONICAL_UPPER_RE = /^[A-Z]{3}$/;
const ASCII_ALPHA_3_RE = /^[A-Za-z]{3}$/;

export function lookupIso4217Currency(code: string): CurrencyMetadata | undefined {
  if (!CANONICAL_UPPER_RE.test(code)) {
    return undefined;
  }
  return ISO4217_CURRENCY_MAP[code];
}

export function isIso4217ListOne(code: string): boolean {
  const entry = lookupIso4217Currency(code);
  return entry !== undefined && (entry.status === 'active' || entry.status === 'non_commerce');
}

export function validateCurrencyCode(code: string): CurrencyMetadata {
  if (!ASCII_ALPHA_3_RE.test(code)) {
    throw new MonetaryValidationError(
      'INVALID_CURRENCY_CODE',
      `Currency code must be exactly 3 ASCII uppercase letters (ISO 4217), got '${code}'`
    );
  }
  if (!CANONICAL_UPPER_RE.test(code)) {
    throw new MonetaryValidationError(
      'NON_CANONICAL_CURRENCY_CODE',
      `Currency code must be canonical uppercase ISO 4217 (e.g. '${code.toUpperCase()}'), got '${code}'`
    );
  }

  const entry = ISO4217_CURRENCY_MAP[code];
  if (!entry) {
    throw new MonetaryValidationError('UNSUPPORTED_CURRENCY', `Unsupported currency code: ${code}`);
  }
  if (entry.status === 'non_commerce') {
    throw new MonetaryValidationError(
      'NON_COMMERCE_CURRENCY',
      `ISO 4217 code '${code}' (${entry.name}, category=${entry.category}) is not an active circulating commerce currency`
    );
  }
  if (entry.status === 'withdrawn') {
    const suffix = entry.withdrawn_date ? ` (${entry.withdrawn_date})` : '';
    throw new MonetaryValidationError(
      'WITHDRAWN_CURRENCY',
      `ISO 4217 currency '${code}' (${entry.name}) was withdrawn${suffix} and is not supported for commerce`
    );
  }
  if (entry.status === 'deprecated') {
    throw new MonetaryValidationError(
      'DEPRECATED_CURRENCY',
      `Currency '${code}' (${entry.name}) is deprecated`
    );
  }
  return entry;
}

export function isActiveCommerceCurrency(code: string): boolean {
  if (!CANONICAL_UPPER_RE.test(code)) return false;
  const entry = ISO4217_CURRENCY_MAP[code];
  return entry !== undefined && entry.status === 'active';
}

export function getCurrencyMinorUnits(code: string): number {
  const entry = validateCurrencyCode(code);
  if (entry.minor_units === null) {
    throw new MonetaryValidationError(
      'NON_COMMERCE_CURRENCY',
      `Currency '${code}' has no numeric minor units`
    );
  }
  return entry.minor_units;
}

export function assertValidMoney<T extends { readonly amount_minor: number; readonly currency: string }>(
  money: T
): T {
  validateCurrencyCode(money.currency);
  if (!Number.isSafeInteger(money.amount_minor)) {
    throw new MonetaryValidationError(
      'INVALID_MONETARY_AMOUNT',
      `Monetary amount_minor must be a safe integer, got ${String(money.amount_minor)}`
    );
  }
  if (money.amount_minor < 0) {
    throw new MonetaryValidationError(
      'NEGATIVE_MONETARY_AMOUNT',
      `Monetary amount_minor must be >= 0, got ${money.amount_minor}`
    );
  }
  return money;
}

export function assertValidSignedMoney(money: SignedMoney): SignedMoney {
  validateCurrencyCode(money.currency);
  if (!Number.isSafeInteger(money.amount_minor)) {
    throw new MonetaryValidationError(
      'INVALID_MONETARY_AMOUNT',
      `Signed monetary amount_minor must be a safe integer, got ${String(money.amount_minor)}`
    );
  }
  return money;
}

export function parseDecimalToMinorUnits(
  raw: string,
  currency: string,
  options?: { readonly allowNegative?: boolean }
): number {
  const minorUnits = getCurrencyMinorUnits(currency);
  const allowNegative = options?.allowNegative ?? false;

  if (raw.length === 0 || raw.trim() !== raw) {
    throw new MonetaryValidationError(
      'INVALID_MONETARY_AMOUNT',
      `Monetary amount must be a non-empty canonical decimal string without surrounding whitespace, got '${raw}'`
    );
  }

  let negative = false;
  let unsigned = raw;
  if (raw.startsWith('-')) {
    if (!allowNegative) {
      throw new MonetaryValidationError(
        'NEGATIVE_MONETARY_AMOUNT',
        `Negative monetary amount is not permitted: '${raw}'`
      );
    }
    negative = true;
    unsigned = raw.slice(1);
  } else if (raw.startsWith('+')) {
    throw new MonetaryValidationError(
      'INVALID_MONETARY_AMOUNT',
      `Explicit '+' sign is not permitted: '${raw}'`
    );
  }

  const parts = unsigned.split('.');
  if (parts.length > 2) {
    throw new MonetaryValidationError(
      'INVALID_MONETARY_AMOUNT',
      `Monetary amount contains multiple decimal separators: '${raw}'`
    );
  }

  const wholePart = parts[0] ?? '';
  const fracPart = parts[1];
  if (!/^\d+$/.test(wholePart)) {
    throw new MonetaryValidationError(
      'INVALID_MONETARY_AMOUNT',
      `Monetary amount must contain ASCII digits: '${raw}'`
    );
  }

  let normalizedFrac = '';
  if (fracPart !== undefined) {
    if (!/^\d+$/.test(fracPart)) {
      throw new MonetaryValidationError(
        'INVALID_MONETARY_AMOUNT',
        `Monetary fractional part must contain ASCII digits: '${raw}'`
      );
    }
    if (minorUnits === 0) {
      throw new MonetaryValidationError(
        'INVALID_MONETARY_PRECISION',
        `Currency ${currency} has 0 minor units and does not permit fractional digits (got '${raw}')`
      );
    }
    if (fracPart.length > minorUnits) {
      throw new MonetaryValidationError(
        'INVALID_MONETARY_PRECISION',
        `Monetary amount '${raw}' has ${fracPart.length} decimal places, exceeding maximum ${minorUnits} for ${currency}`
      );
    }
    normalizedFrac = fracPart;
  }

  const combinedDigits = `${wholePart}${normalizedFrac.padEnd(minorUnits, '0')}`;
  const bigVal = BigInt(combinedDigits);
  const signedBig = negative && bigVal !== 0n ? -bigVal : bigVal;
  const maxSafe = BigInt(Number.MAX_SAFE_INTEGER);
  const minSafe = BigInt(Number.MIN_SAFE_INTEGER);
  if (signedBig > maxSafe || signedBig < minSafe) {
    throw new MonetaryValidationError(
      'ARITHMETIC_OVERFLOW',
      `Monetary amount '${raw}' (${currency}) exceeds JS safe integer minor-unit bounds`
    );
  }
  return Number(signedBig);
}

export function formatMinorUnitsDecimal(amountMinor: number, currency: string): string {
  const minorUnits = getCurrencyMinorUnits(currency);
  if (!Number.isSafeInteger(amountMinor)) {
    throw new MonetaryValidationError(
      'INVALID_MONETARY_AMOUNT',
      `Monetary amount_minor must be a safe integer, got ${String(amountMinor)}`
    );
  }
  const raw = BigInt(amountMinor);
  const negative = raw < 0n;
  const abs = negative ? -raw : raw;
  const sign = negative ? '-' : '';
  if (minorUnits === 0) {
    return `${sign}${abs.toString()}`;
  }
  const factor = 10n ** BigInt(minorUnits);
  const whole = abs / factor;
  const frac = (abs % factor).toString().padStart(minorUnits, '0');
  return `${sign}${whole.toString()}.${frac}`;
}

export function addMoney<T extends { readonly amount_minor: number; readonly currency: string }>(
  a: T,
  b: T
): { readonly amount_minor: number; readonly currency: T['currency'] } {
  assertValidMoney(a);
  assertValidMoney(b);
  if (a.currency !== b.currency) {
    throw new MonetaryValidationError(
      'CURRENCY_MISMATCH',
      `Cannot add incompatible currencies: ${a.currency} and ${b.currency}`
    );
  }
  const sum = BigInt(a.amount_minor) + BigInt(b.amount_minor);
  if (sum > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new MonetaryValidationError('ARITHMETIC_OVERFLOW', 'Monetary addition overflowed safe integer');
  }
  return { amount_minor: Number(sum), currency: a.currency };
}

export function subtractMoney<T extends { readonly amount_minor: number; readonly currency: string }>(
  a: T,
  b: T
): { readonly amount_minor: number; readonly currency: T['currency'] } {
  assertValidMoney(a);
  assertValidMoney(b);
  if (a.currency !== b.currency) {
    throw new MonetaryValidationError(
      'CURRENCY_MISMATCH',
      `Cannot subtract incompatible currencies: ${a.currency} and ${b.currency}`
    );
  }
  const diff = BigInt(a.amount_minor) - BigInt(b.amount_minor);
  if (diff < 0n) {
    throw new MonetaryValidationError('ARITHMETIC_OVERFLOW', 'Monetary subtraction underflowed below 0');
  }
  return { amount_minor: Number(diff), currency: a.currency };
}

export interface LocalizedMoneyFormatOptions {
  /** Explicit BCP-47 display locale (defaults to `'en-US'`). Never used to infer or alter transaction currency. */
  readonly locale?: string;
  /** When `true`, explicitly appends the canonical ISO 4217 currency code for unambiguous display. */
  readonly showCurrencyCode?: boolean;
}

function resolveLocaleSeparators(locale: string): { group: string; decimal: string } {
  try {
    const parts = new Intl.NumberFormat(locale, {
      useGrouping: true,
      minimumFractionDigits: 2,
      maximumFractionDigits: 2,
    }).formatToParts(1234567.89);
    const group = parts.find((p) => p.type === 'group')?.value ?? ',';
    const decimal = parts.find((p) => p.type === 'decimal')?.value ?? '.';
    return { group, decimal };
  } catch {
    return { group: ',', decimal: '.' };
  }
}

function groupDigitsWithSeparator(digits: string, separator: string): string {
  return digits.replace(/\B(?=(\d{3})+(?!\d))/g, separator);
}

export function formatMoneyLocalized(
  money: { readonly amount_minor: number; readonly currency: string },
  options?: LocalizedMoneyFormatOptions
): string {
  const meta = validateCurrencyCode(money.currency);
  if (!Number.isSafeInteger(money.amount_minor)) {
    throw new MonetaryValidationError(
      'INVALID_MONETARY_AMOUNT',
      `Monetary amount_minor must be a safe integer, got ${String(money.amount_minor)}`
    );
  }
  const minorUnits = meta.minor_units ?? 2;
  const locale = options?.locale ?? 'en-US';
  const { group, decimal } = resolveLocaleSeparators(locale);

  const raw = BigInt(money.amount_minor);
  const negative = raw < 0n;
  const abs = negative ? -raw : raw;
  const sign = negative ? '-' : '';
  const factor = 10n ** BigInt(minorUnits);
  const major = abs / factor;
  const minor = abs % factor;

  const formattedMajor = groupDigitsWithSeparator(major.toString(), group);
  const formattedFrac =
    minorUnits > 0 ? `${decimal}${minor.toString().padStart(minorUnits, '0')}` : '';
  const numericBody = `${formattedMajor}${formattedFrac}`;

  const symbolIsCode = meta.symbol === meta.code;
  const base = symbolIsCode
    ? `${sign}${meta.code} ${numericBody}`
    : `${sign}${meta.symbol}${numericBody}`;

  if (options?.showCurrencyCode && !symbolIsCode) {
    return `${base} ${meta.code}`;
  }
  return base;
}

export type CurrencyCode =
  | 'USD'
  | 'EUR'
  | 'GBP'
  | 'VND'
  | 'JPY'
  | 'SGD'
  | 'KWD'
  | 'CAD'
  | 'AUD'
  | 'CHF'
  | 'KRW'
  | 'BHD'
  | 'OMR'
  | 'JOD'
  | 'TND'
  | 'XCG'
  | (string & {});

export interface Money {
  /** Integer minor units (e.g. 1999 = $19.99 USD, 250000 = 250,000 VND) */
  readonly amount_minor: number;
  readonly currency: CurrencyCode;
}

export interface ApiError {
  readonly code: string;
  readonly message: string;
  readonly request_id: string;
  readonly details?: Record<string, unknown>;
}

export interface CursorPage<T> {
  readonly items: readonly T[];
  readonly next_cursor: string | null;
}

export interface AdministrativeAreaEntry {
  readonly kind: string;
  readonly code?: string | null;
  readonly name: string;
  readonly is_legacy?: boolean;
}

export interface Address {
  readonly recipient_name: string;
  readonly company?: string | null;
  readonly organization?: string | null;
  readonly line1: string;
  readonly line2?: string | null;
  readonly dependent_locality?: string | null;
  readonly city: string;
  readonly locality?: string | null;
  readonly region_code?: string | null;
  readonly subdivision_code?: string | null;
  readonly administrative_areas?: readonly AdministrativeAreaEntry[];
  readonly postal_code?: string | null;
  readonly country_code: string;
  readonly delivery_instructions?: string | null;
  readonly phone?: string | null;
  readonly raw_input?: Record<string, unknown> | null;
}

export type CountryReadinessState = 'supported' | 'conditional' | 'pending_review' | 'blocked';
export type ProductKind = 'physical' | 'digital' | 'service';
export type MerchantDefaultRegionPolicy =
  | 'allow_listed_only'
  | 'allow_platform_permitted'
  | 'deny_all';
export type MarketAccessOutcome = 'ALLOW' | 'DENY' | 'REQUIRES_REVIEW' | 'CONDITIONAL';

export interface GeographySubdivision {
  readonly code: string;
  readonly short_code: string;
  readonly country_code: string;
  readonly parent_code: string | null;
  readonly depth: number;
  readonly stable_id: string;
  readonly subdivision_kind: string;
  readonly name_en: string;
  readonly display_name: string;
}

export interface AddressFormattingProfile {
  readonly country_code: string;
  readonly postal_code_requirement: PostalCodeRequirement;
  readonly postal_code_label: string;
  readonly subdivision_requirement: SubdivisionRequirement;
  readonly subdivision_label: string;
  readonly locality_label: string;
  readonly dependent_locality_label: string | null;
  readonly supports_legacy_district: boolean;
  readonly advisory_postal_pattern: string | null;
}

export interface GeographySubdivisionsResponse {
  readonly country_code: string;
  readonly dataset_version: string;
  readonly address_profile: AddressFormattingProfile;
  readonly count: number;
  readonly items: readonly GeographySubdivision[];
}

export interface SubdivisionRestrictionRule {
  readonly subdivision_code: string;
  readonly action: 'allow' | 'block';
  readonly reason?: string | null;
}

export interface MerchantSalesRegionPolicyInput {
  readonly default_policy: MerchantDefaultRegionPolicy;
  readonly allowed_countries?: readonly string[];
  readonly blocked_countries?: readonly string[];
  readonly subdivision_restrictions?: readonly SubdivisionRestrictionRule[];
  readonly required_conditions?: readonly string[];
  readonly effective_from?: string | null;
  readonly effective_until?: string | null;
}

export interface MerchantSalesRegionPolicy {
  readonly store_id: string;
  readonly policy_version: number;
  readonly default_policy: MerchantDefaultRegionPolicy;
  readonly allowed_countries: readonly string[];
  readonly blocked_countries: readonly string[];
  readonly subdivision_restrictions: readonly SubdivisionRestrictionRule[];
  readonly required_conditions: readonly string[];
  readonly effective_from?: string | null;
  readonly effective_until?: string | null;
  readonly updated_at: string;
}

export interface ProductMarketRestrictionInput {
  readonly product_id: string;
  readonly variant_id?: string | null;
  readonly product_kind: ProductKind;
  readonly allowed_countries?: readonly string[];
  readonly blocked_countries?: readonly string[];
  readonly blocked_subdivisions?: readonly string[];
  readonly required_conditions?: readonly string[];
  readonly active?: boolean;
}

export interface ProductMarketRestriction {
  readonly id: string;
  readonly store_id: string;
  readonly product_id: string;
  readonly variant_id?: string | null;
  readonly product_kind: ProductKind;
  readonly allowed_countries: readonly string[];
  readonly blocked_countries: readonly string[];
  readonly blocked_subdivisions: readonly string[];
  readonly required_conditions: readonly string[];
  readonly active: boolean;
  readonly policy_version: number;
}

export interface PlatformCountryReadinessItem {
  readonly country_code: string;
  readonly alpha3: string;
  readonly numeric_code: string;
  readonly stable_id: string;
  readonly official_name_en: string;
  readonly entity_type: GeographicEntityType;
  readonly readiness_state: CountryReadinessState;
  readonly policy_version: number;
  readonly policy_source: string;
  readonly required_conditions: readonly string[];
  readonly gate_evidence: readonly Record<string, unknown>[];
  readonly owner_authorization_ref: string | null;
  readonly notes: string | null;
  readonly has_platform_hard_block: boolean;
  readonly updated_at: string;
}

export interface PlatformReadinessSummary {
  readonly total_countries: number;
  readonly supported_count: number;
  readonly conditional_count: number;
  readonly pending_review_count: number;
  readonly blocked_count: number;
  readonly items: readonly PlatformCountryReadinessItem[];
}

export interface MarketAccessDecision {
  readonly outcome: MarketAccessOutcome;
  readonly decision_code: string;
  readonly reason_code: string;
  readonly policy_source: string;
  readonly country_code: string;
  readonly subdivision_code?: string | null;
  readonly store_id: string;
  readonly product_id?: string | null;
  readonly variant_id?: string | null;
  readonly product_kind: ProductKind;
  readonly policy_version: string;
  readonly required_conditions: readonly string[];
  readonly decided_at: string;
  readonly trace_id: string;
  readonly customer_safe_message: string;
}

export interface StorefrontMarketAccessDecision {
  readonly allowed: boolean;
  readonly outcome: MarketAccessOutcome;
  readonly reason_code: string;
  readonly country_code: string;
  readonly subdivision_code?: string | null;
  readonly policy_version: string;
  readonly message: string;
}

export interface MarketAccessAuditEntry {
  readonly id: string;
  readonly store_id: string;
  readonly event_kind: string;
  readonly cart_id?: string | null;
  readonly checkout_session_id?: string | null;
  readonly order_id?: string | null;
  readonly product_id?: string | null;
  readonly variant_id?: string | null;
  readonly country_code?: string | null;
  readonly subdivision_code?: string | null;
  readonly product_kind?: string | null;
  readonly outcome: string;
  readonly decision_code: string;
  readonly reason_code: string;
  readonly policy_source: string;
  readonly policy_version: string;
  readonly required_conditions: readonly string[];
  readonly actor_type: string;
  readonly actor_id?: string | null;
  readonly trace_id: string;
  readonly decided_at: string;
}

export interface ProductVariant {
  readonly id: string;
  readonly product_id: string;
  readonly sku: string;
  readonly barcode?: string | null;
  readonly title: string;
  readonly price: Money;
  readonly compare_at_price?: Money | null;
  readonly available_for_sale: boolean;
  readonly available_quantity?: number;
  readonly requires_shipping: boolean;
  readonly options?: Readonly<Record<string, string>>;
  readonly track_inventory?: boolean;
  readonly allow_backorder?: boolean;
}

export interface ProductMedia {
  readonly id: string;
  readonly url: string;
  readonly alt_text?: string | null;
  readonly width_px?: number | null;
  readonly height_px?: number | null;
  readonly position: number;
  readonly variant_id?: string | null;
}

export interface ProductOptionAxis {
  readonly name: string;
  readonly position: number;
  readonly values: readonly string[];
}

export interface ProductCategoryRef {
  readonly id: string;
  readonly handle: string;
  readonly name: string;
}

export interface ProductAttribute {
  readonly code: string;
  readonly name: string;
  readonly value_type: string;
  readonly value: string;
}

export type StorefrontProductSort = 'newest' | 'title_asc' | 'price_asc' | 'price_desc';

export type ProductStatus = 'draft' | 'active' | 'archived';
export type TaxClass = 'standard' | 'reduced' | 'zero' | 'exempt' | 'non_taxable';

export interface Product {
  readonly id: string;
  readonly store_id: string;
  readonly title: string;
  readonly subtitle?: string | null;
  readonly handle: string;
  readonly description_html?: string | null;
  readonly status: ProductStatus;
  readonly tax_class: TaxClass;
  readonly variants: readonly ProductVariant[];
  readonly version: number;
  readonly published_at?: string | null;
  readonly seo_title?: string | null;
  readonly seo_description?: string | null;
  readonly media?: readonly ProductMedia[];
  readonly options?: readonly ProductOptionAxis[];
  readonly categories?: readonly ProductCategoryRef[];
  readonly attributes?: readonly ProductAttribute[];
}

export interface CartLine {
  readonly id: string;
  readonly variant_id: string;
  readonly sku: string;
  readonly title: string;
  readonly quantity: number;
  readonly unit_price: Money;
  readonly line_subtotal: Money;
  readonly requires_shipping?: boolean;
  readonly product_handle?: string | null;
}

export type CartStatus = 'open' | 'converted' | 'abandoned' | 'expired';

export interface Cart {
  readonly id: string;
  readonly store_id: string;
  readonly currency: CurrencyCode;
  readonly status: CartStatus;
  readonly coupon_code?: string | null;
  readonly cart_token?: string | null;
  readonly cart_access_token?: string | null;
  readonly lines: readonly CartLine[];
  readonly subtotal: Money;
  readonly discount_total: Money;
  readonly version: number;
}

export type CheckoutStatus =
  | 'open'
  | 'quoted'
  | 'payment_pending'
  | 'requires_action'
  | 'completed'
  | 'expired'
  | 'cancelled';

export interface CheckoutQuoteRequest {
  readonly cart_id: string;
  readonly customer_email: string;
  readonly shipping_address?: Address;
  readonly billing_address?: Address;
  readonly shipping_method_id?: string | null;
  readonly fx_quote_id?: string | null;
}

export interface CheckoutSession {
  readonly id: string;
  readonly cart_id: string;
  readonly status: CheckoutStatus;
  readonly currency: CurrencyCode;
  readonly subtotal: Money;
  readonly discount_total: Money;
  readonly shipping_total: Money;
  readonly tax_total: Money;
  readonly grand_total: Money;
  readonly tax_inclusive?: boolean;
  readonly quote_fingerprint: string;
  readonly expires_at: string;
  readonly version: number;
  readonly market_policy_version?: string;
  readonly market_decision_code?: string;
  readonly tax_provider_id?: string;
  readonly tax_rule_version?: number;
  readonly tax_calculation_ref?: string;
  readonly fx_quote_id?: string | null;
  readonly fx_snapshot?: Record<string, unknown> | null;
}

export interface StorefrontShippingQuoteOption {
  readonly method_id: string;
  readonly zone_id: string;
  readonly zone_name: string;
  readonly method_code: string;
  readonly method_name: string;
  readonly carrier_code?: string | null;
  readonly rate_id: string;
  readonly rate_type: string;
  readonly base_amount: Money;
  readonly effective_amount: Money;
  readonly free_threshold_applied: boolean;
  readonly estimated_days_min?: number | null;
  readonly estimated_days_max?: number | null;
  readonly tax_class: string;
}

export interface StorefrontShippingQuoteRequest {
  readonly cart_id: string;
  readonly shipping_address?: Address;
  readonly selected_method_id?: string | null;
}

export interface StorefrontShippingQuotes {
  readonly cart_id: string;
  readonly currency: CurrencyCode;
  readonly requires_shipping: boolean;
  readonly pre_discount_subtotal: Money;
  readonly post_discount_subtotal: Money;
  readonly eligible_quotes: readonly StorefrontShippingQuoteOption[];
  readonly selected_quote?: StorefrontShippingQuoteOption | null;
  readonly shipping_discount: Money;
  readonly net_shipping: Money;
  readonly config_fingerprint: string;
  readonly expires_at: string;
}

export type PaymentProviderCode = 'stripe_v1' | 'manual_v1' | 'vnpay_v1';

export interface CheckoutConfirmRequest {
  readonly quote_fingerprint: string;
  readonly payment_provider: PaymentProviderCode;
  readonly return_url?: string;
  readonly require_3ds_action?: boolean;
}

export interface CheckoutConfirmResponse {
  readonly checkout_id: string;
  readonly order_id: string;
  readonly order_number: string;
  readonly status: 'payment_pending' | 'requires_action' | 'completed';
  readonly payment_intent_id: string;
  readonly provider_client_secret?: string | null;
  readonly redirect_url?: string | null;
  readonly guest_lookup_token?: string | null;
  readonly stripe_publishable_key?: string | null;
  readonly presentment_currency?: string | null;
  readonly settlement_currency?: string | null;
  readonly payment_provider_capability_version?: string | null;
  readonly tax_calculation_ref?: string | null;
  readonly fx_quote_id?: string | null;
  readonly fx_snapshot?: Record<string, unknown> | null;
}

export type StripeMode = 'test' | 'live';

export interface StorefrontPaymentConfig {
  readonly stripe_enabled: boolean;
  readonly stripe_mode?: StripeMode | null;
  readonly stripe_publishable_key?: string | null;
  readonly stripe_status: string;
  readonly manual_enabled: boolean;
}

export interface PaymentIntentStatus {
  readonly payment_intent_id: string;
  readonly order_id: string;
  readonly order_number: string;
  readonly provider: string;
  readonly provider_mode: 'test' | 'live' | 'offline';
  readonly provider_intent_ref?: string | null;
  readonly intent_status: string;
  readonly order_status: string;
  readonly order_payment_status: string;
  readonly amount: Money;
  readonly reconciled_with_provider: boolean;
  readonly last_reconciled_at?: string | null;
}

export interface UpsertStoreStripeConfigRequest {
  readonly mode: StripeMode;
  readonly enabled?: boolean;
  readonly stripe_account_id: string;
  readonly publishable_key: string;
  readonly secret_key: string;
  readonly webhook_secret: string;
  readonly stripe_api_version?: string;
  readonly capture_method?: 'automatic' | 'manual';
  readonly verification_evidence_ref?: string;
}

export interface RotateStripeSecretsRequest {
  readonly mode: StripeMode;
  readonly new_secret_key?: string;
  readonly new_webhook_secret?: string;
  readonly webhook_grace_hours?: number;
}

export interface StoreStripeConfigView {
  readonly id: string;
  readonly store_id: string;
  readonly mode: StripeMode;
  readonly enabled: boolean;
  readonly status:
    | 'not_configured'
    | 'test_configured'
    | 'test_verified'
    | 'live_configured'
    | 'live_verified';
  readonly stripe_account_id: string;
  readonly publishable_key: string;
  readonly secret_key_hint: string;
  readonly has_webhook_secret: boolean;
  readonly webhook_secret_rotation_active: boolean;
  readonly stripe_api_version: string;
  readonly capture_method: string;
  readonly encryption_format: string;
  readonly verified_at?: string | null;
  readonly verification_evidence_ref?: string | null;
  readonly rotated_at?: string | null;
  readonly updated_at: string;
}

export interface Category {
  readonly id: string;
  readonly parent_id?: string | null;
  readonly handle: string;
  readonly name: string;
  readonly description?: string | null;
  readonly position: number;
}

export type StoreStatus = 'onboarding' | 'active' | 'maintenance' | 'suspended';

export interface OnboardingChecklist {
  readonly store_profile_complete: boolean;
  readonly location_configured: boolean;
  readonly tax_configured: boolean;
  readonly shipping_configured: boolean;
  readonly payment_configured: boolean;
  readonly first_product_published: boolean;
}

export interface StoreAdminView {
  readonly id: string;
  readonly slug: string;
  readonly name: string;
  readonly default_currency: CurrencyCode;
  readonly default_locale: string;
  readonly timezone: string;
  readonly tax_inclusive_pricing: boolean;
  readonly status: StoreStatus;
  readonly onboarding_checklist: OnboardingChecklist;
}

export interface UpdateStoreSettingsRequest {
  readonly name?: string;
  readonly legal_name?: string;
  readonly default_currency?: CurrencyCode;
  readonly default_locale?: string;
  readonly timezone?: string;
  readonly tax_inclusive_pricing?: boolean;
  readonly status?: StoreStatus;
}

export interface AddProductMediaRequest {
  readonly storage_key: string;
  readonly public_url: string;
  readonly mime_type: 'image/jpeg' | 'image/png' | 'image/webp' | 'image/avif';
  readonly byte_size: number;
  readonly width_px?: number | null;
  readonly height_px?: number | null;
  readonly alt_text: string;
  readonly sha256_hex: string;
  readonly variant_id?: string | null;
}

export interface ProductAttributeValueInput {
  readonly attribute_id: string;
  readonly value_text?: string | null;
  readonly value_int?: number | null;
  readonly value_bool?: boolean | null;
  readonly value_json?: unknown;
}

export interface SetProductAttributesRequest {
  readonly attributes: readonly ProductAttributeValueInput[];
}

export interface AssociateProductCategoriesRequest {
  readonly category_ids: readonly string[];
}

export interface InventoryBalance {
  readonly id: string;
  readonly variant_id: string;
  readonly location_id: string;
  readonly on_hand: number;
  readonly reserved: number;
  readonly allocated: number;
  readonly available_to_sell: number;
  readonly allow_backorder: boolean;
  readonly version: number;
}

export interface AdjustInventoryRequest {
  readonly variant_id: string;
  readonly location_id?: string | null;
  readonly quantity_delta: number;
  readonly reason: string;
  readonly reason_code?: string | null;
}

export interface SyncInventoryBalanceRequest {
  readonly sku: string;
  readonly location_code: string;
  readonly on_hand: number;
  readonly reason: string;
}

export interface ReconcileRefundRequest {
  readonly succeeded: boolean;
  readonly provider_refund_ref?: string | null;
  readonly failure_reason?: string | null;
}

export type OrderStatus = 'draft' | 'placed' | 'confirmed' | 'completed' | 'cancelled';
export type PaymentStatus =
  | 'pending'
  | 'authorized'
  | 'partially_paid'
  | 'paid'
  | 'partially_refunded'
  | 'refunded'
  | 'voided'
  | 'failed';
export type FulfillmentStatus = 'unfulfilled' | 'partially_fulfilled' | 'fulfilled' | 'cancelled';
export type ReturnStatus = 'none' | 'return_requested' | 'partially_returned' | 'returned';

export interface OrderLine {
  readonly id: string;
  readonly variant_id?: string | null;
  readonly sku_snapshot: string;
  readonly name_snapshot: string;
  readonly quantity: number;
  readonly unit_amount: Money;
  readonly subtotal_amount: Money;
  readonly discount_amount: Money;
  readonly tax_amount: Money;
  readonly total_amount: Money;
}

export interface Order {
  readonly id: string;
  readonly store_id: string;
  readonly order_number: string;
  readonly customer_email: string;
  readonly order_status: OrderStatus;
  readonly payment_status: PaymentStatus;
  readonly fulfillment_status: FulfillmentStatus;
  readonly return_status: ReturnStatus;
  readonly subtotal: Money;
  readonly discount_total: Money;
  readonly shipping_total: Money;
  readonly tax_total: Money;
  readonly total: Money;
  readonly lines: readonly OrderLine[];
  readonly placed_at: string;
}

export interface CreateRefundRequest {
  readonly payment_intent_id: string;
  readonly amount: Money;
  readonly reason: string;
}

export interface Refund {
  readonly id: string;
  readonly order_id: string;
  readonly payment_intent_id: string;
  readonly amount: Money;
  readonly status: 'requested' | 'approved' | 'processing' | 'succeeded' | 'failed' | 'cancelled';
  readonly reason: string;
  readonly created_at: string;
}

export interface CreateFulfillmentRequest {
  readonly location_id: string;
  readonly carrier?: string;
  readonly tracking_number?: string;
  readonly tracking_url?: string;
  readonly lines: readonly {
    readonly order_line_id: string;
    readonly quantity: number;
  }[];
}

export interface Fulfillment {
  readonly id: string;
  readonly order_id: string;
  readonly location_id: string;
  readonly status: 'pending' | 'allocated' | 'packed' | 'shipped' | 'delivered' | 'cancelled';
  readonly carrier?: string | null;
  readonly tracking_number?: string | null;
  readonly created_at: string;
}

export interface AdminLoginRequest {
  readonly email: string;
  readonly password: string;
  readonly store_id?: string | null;
}

export interface AdminLoginResponse {
  readonly session_id: string;
  readonly challenge_id: string;
  readonly mfa_required: boolean;
  readonly mfa_challenge_token: string;
  readonly access_token: string | null;
  readonly store_id: string;
  readonly expires_at: string;
}

export interface AdminMfaVerifyRequest {
  readonly totp_code?: string | null;
  readonly recovery_code?: string | null;
  readonly rotate_session?: boolean | null;
  readonly revoke_session?: boolean | null;
}

export interface AdminMfaVerifyResponse {
  readonly session_id: string;
  readonly access_token?: string | null;
  readonly mfa_verified: boolean;
  readonly step_up_verified_until: string;
  readonly expires_at: string;
  readonly store_id: string;
  readonly user_id: string;
}

export type EmailProviderKind = 'disabled' | 'console_sink' | 'smtp' | 'resend_https';
export type SmtpTlsMode = 'starttls' | 'implicit_tls' | 'none_local_test';

export interface AdminEmailConfigView {
  readonly store_id: string;
  readonly provider_kind: EmailProviderKind;
  readonly enabled: boolean;
  readonly from_name: string;
  readonly from_email: string;
  readonly reply_to_email?: string | null;
  readonly smtp_host?: string | null;
  readonly smtp_port?: number | null;
  readonly smtp_tls_mode: SmtpTlsMode;
  readonly smtp_username?: string | null;
  readonly has_credential: boolean;
  readonly credential_hint?: string | null;
  readonly api_endpoint_url?: string | null;
  readonly notify_order_confirmed: boolean;
  readonly notify_fulfillment_shipped: boolean;
  readonly notify_refund_succeeded: boolean;
  readonly last_tested_at?: string | null;
  readonly updated_at?: string | null;
}

export interface UpsertEmailConfigRequest {
  readonly provider_kind: EmailProviderKind;
  readonly enabled: boolean;
  readonly from_name: string;
  readonly from_email: string;
  readonly reply_to_email?: string | null;
  readonly smtp_host?: string | null;
  readonly smtp_port?: number | null;
  readonly smtp_tls_mode?: SmtpTlsMode | null;
  readonly smtp_username?: string | null;
  readonly credential?: string | null;
  readonly api_endpoint_url?: string | null;
  readonly notify_order_confirmed?: boolean | null;
  readonly notify_fulfillment_shipped?: boolean | null;
  readonly notify_refund_succeeded?: boolean | null;
}

export interface SendTestEmailRequest {
  readonly recipient_email: string;
  readonly locale?: string | null;
}

export interface AdminEmailDeliveryView {
  readonly id: string;
  readonly store_id: string;
  readonly outbox_event_id?: string | null;
  readonly template_key: string;
  readonly locale: string;
  readonly recipient_email_sha256: string;
  readonly subject: string;
  readonly status: 'queued' | 'retry_scheduled' | 'sent' | 'dead_lettered' | 'suppressed_tombstone';
  readonly attempts: number;
  readonly max_attempts: number;
  readonly next_attempt_at: string;
  readonly provider_message_id?: string | null;
  readonly last_error_sanitized?: string | null;
  readonly sent_at?: string | null;
  readonly dead_lettered_at?: string | null;
  readonly created_at: string;
}

export interface OnboardingStepView {
  readonly key: string;
  readonly title: string;
  readonly description: string;
  readonly completed: boolean;
  readonly auto_detected: boolean;
  readonly acknowledged: boolean;
  readonly action_path: string;
}

export interface AdminOnboardingStatusView {
  readonly store_id: string;
  readonly completed_steps: number;
  readonly total_steps: number;
  readonly percent_complete: number;
  readonly is_complete: boolean;
  readonly dismissed_at?: string | null;
  readonly completed_at?: string | null;
  readonly steps: readonly OnboardingStepView[];
}

export interface UpdateOnboardingStateRequest {
  readonly acknowledge_step?: string | null;
  readonly unacknowledge_step?: string | null;
  readonly dismissed?: boolean | null;
}

export interface ThemePageLayoutView {
  readonly id: string;
  readonly store_id: string;
  readonly page_key: string;
  readonly draft_sections: readonly Record<string, unknown>[];
  readonly published_sections?: readonly Record<string, unknown>[] | null;
  readonly published_version: number;
  readonly published_etag?: string | null;
  readonly draft_updated_at?: string;
  readonly published_at?: string | null;
}

export interface ThemeLayoutRevisionView {
  readonly id: string;
  readonly page_key: string;
  readonly version: number;
  readonly sections: readonly Record<string, unknown>[];
  readonly etag: string;
  readonly created_at: string;
}

export interface StorefrontPublishedLayoutView {
  readonly page_key: string;
  readonly version: number;
  readonly etag: string;
  readonly sections: readonly Record<string, unknown>[];
}

export type InventoryRoutingStrategy = 'fewest_splits' | 'nearest_region' | 'priority_order';

export interface InventoryRoutingPolicyView {
  readonly store_id: string;
  readonly strategy: InventoryRoutingStrategy;
  readonly allow_split_shipments: boolean;
  readonly max_splits_per_order: number;
  readonly prefer_single_location_when_possible: boolean;
}

export interface GiftCardView {
  readonly id: string;
  readonly last_four: string;
  readonly currency: string;
  readonly initial_amount_minor: number;
  readonly balance_minor: number;
  readonly status: string;
  readonly plaintext_code_once?: string | null;
}

export interface GiftCardRedemptionResult {
  readonly gift_card_id: string;
  readonly transaction_id: string;
  readonly redeemed_minor: number;
  readonly remaining_balance_minor: number;
  readonly replayed: boolean;
}

export interface BulkJobView {
  readonly id: string;
  readonly job_kind: string;
  readonly status: string;
  readonly total_rows: number;
  readonly processed_rows: number;
  readonly succeeded_rows: number;
  readonly failed_rows: number;
  readonly error_report: readonly Record<string, unknown>[];
  readonly output_payload?: string | null;
}

export interface StoreAdapterConfigView {
  readonly adapter_kind: string;
  readonly enabled: boolean;
  readonly endpoint_url?: string | null;
  readonly public_identifier?: string | null;
  readonly has_secret: boolean;
  readonly secret_hint?: string | null;
}

export interface ThemeAsset {
  readonly asset_key: string;
  readonly url: string;
  readonly mime_type: string;
  readonly alt_text?: string | null;
}

export interface ThemeConfiguration {
  readonly theme_id: string;
  readonly name: string;
  readonly theme_version: string;
  readonly compatibility_version: string;
  readonly locale: string;
  readonly revision: number;
  readonly etag: string;
  readonly is_system_default: boolean;
  readonly tokens: Record<string, unknown>;
  readonly sections: Record<string, unknown>;
  readonly layout: Record<string, unknown>;
  readonly navigation: Record<string, unknown>;
  readonly components: Record<string, unknown>;
  readonly assets: readonly ThemeAsset[];
  readonly responsive: Record<string, unknown>;
}

export interface InstallAppRequest {
  readonly app_identifier: string;
  readonly name: string;
  readonly description?: string;
  readonly version: string;
  readonly publisher?: string;
  readonly sdk_constraint: string;
  readonly permissions: readonly string[];
  readonly supported_events?: readonly string[];
  readonly admin_extensions?: readonly Record<string, unknown>[];
  readonly theme_extensions?: readonly Record<string, unknown>[];
}

export interface InstalledApp {
  readonly id: string;
  readonly store_id: string;
  readonly app_identifier: string;
  readonly name: string;
  readonly description: string;
  readonly version: string;
  readonly publisher: string;
  readonly sdk_constraint: string;
  readonly status: 'active' | 'disabled' | 'revoked';
  readonly permissions: readonly string[];
  readonly supported_events: readonly string[];
  readonly secret_key_version: number;
  readonly installed_at: string;
  readonly revoked_at?: string | null;
  readonly api_key?: string | null;
  readonly webhook_signing_secret?: string | null;
}

export interface CreateWebhookSubscriptionRequest {
  readonly event_type:
    | 'product.published.v1'
    | 'order.placed.v1'
    | 'payment.captured.v1'
    | 'fulfillment.created.v1'
    | 'refund.succeeded.v1';
  readonly target_url: string;
  readonly description?: string | null;
}

export interface WebhookSubscription {
  readonly id: string;
  readonly store_id: string;
  readonly installed_app_id: string;
  readonly event_type: string;
  readonly target_url: string;
  readonly description?: string | null;
  readonly active: boolean;
  readonly secret_key_version: number;
  readonly consecutive_failures: number;
  readonly last_delivery_status?: string | null;
  readonly last_delivery_at?: string | null;
  readonly suspended_at?: string | null;
  readonly created_at: string;
  readonly signing_secret?: string | null;
  readonly verification_challenge?: string | null;
}

// =============================================================================
// P4-03 Merchant Admin Dashboard Contracts
// =============================================================================

export interface AdminMeResponse {
  readonly session_id: string;
  readonly user_id: string;
  readonly email: string;
  readonly full_name: string;
  readonly store_id: string;
  readonly store_slug: string;
  readonly store_name: string;
  readonly store_currency: string;
  readonly role_slug: string;
  readonly permissions: readonly string[];
  readonly mfa_verified: boolean;
  readonly is_platform_admin: boolean;
  readonly step_up_verified_until?: string | null;
  readonly expires_at: string;
}

export interface PaymentStatusSummary {
  readonly paid: number;
  readonly pending: number;
  readonly partially_refunded: number;
  readonly refunded: number;
  readonly failed: number;
}

export interface FulfillmentStatusSummary {
  readonly unfulfilled: number;
  readonly partially_fulfilled: number;
  readonly fulfilled: number;
  readonly cancelled: number;
}

export interface DailyAnalyticsPoint {
  readonly date: string;
  readonly order_count: number;
  readonly gross_revenue_minor: number;
}

export interface LowStockAlertItem {
  readonly balance_id: string;
  readonly variant_id: string;
  readonly sku: string;
  readonly product_title: string;
  readonly location_code: string;
  readonly on_hand: number;
  readonly reserved: number;
  readonly allocated: number;
  readonly available: number;
  readonly low_stock_threshold: number;
}

export interface RecentOrderItem {
  readonly id: string;
  readonly order_number: string;
  readonly customer_email: string;
  readonly currency: string;
  readonly total_minor: number;
  readonly order_status: string;
  readonly payment_status: string;
  readonly fulfillment_status: string;
  readonly placed_at: string;
}

export interface RecentActivityItem {
  readonly id: string;
  readonly actor_type: string;
  readonly actor_id: string;
  readonly action: string;
  readonly target_type: string;
  readonly target_id: string;
  readonly request_id: string;
  readonly occurred_at: string;
}

export interface AdminAnalyticsOverviewResponse {
  readonly range: string;
  readonly from: string;
  readonly to: string;
  readonly currency: string;
  readonly gross_revenue_minor: number;
  readonly refunded_minor: number;
  readonly net_revenue_minor: number;
  readonly order_count: number;
  readonly average_order_value_minor: number;
  readonly active_promotions_count: number;
  readonly low_stock_count: number;
  readonly out_of_stock_count: number;
  readonly payment_breakdown: PaymentStatusSummary;
  readonly fulfillment_breakdown: FulfillmentStatusSummary;
  readonly daily_series: readonly DailyAnalyticsPoint[];
  readonly low_stock_alerts: readonly LowStockAlertItem[];
  readonly recent_orders: readonly RecentOrderItem[];
  readonly recent_activity: readonly RecentActivityItem[];
}

export interface AdminCategoryItem {
  readonly id: string;
  readonly store_id: string;
  readonly parent_id?: string | null;
  readonly handle: string;
  readonly name: string;
  readonly description?: string | null;
  readonly position: number;
  readonly active: boolean;
  readonly created_at: string;
}

export interface CreateAdminCategoryRequest {
  readonly handle: string;
  readonly name: string;
  readonly description?: string | null;
  readonly parent_id?: string | null;
  readonly position?: number;
  readonly active?: boolean;
}

export interface AdminCustomerListItem {
  readonly id: string;
  readonly store_id: string;
  readonly display_name: string;
  readonly masked_email: string;
  readonly status: string;
  readonly anonymized_at?: string | null;
  readonly order_count: number;
  readonly created_at: string;
}

export interface AdminCustomerDetailResponse {
  readonly id: string;
  readonly store_id: string;
  readonly email: string;
  readonly first_name?: string | null;
  readonly last_name?: string | null;
  readonly phone?: string | null;
  readonly locale?: string | null;
  readonly status: string;
  readonly anonymized_at?: string | null;
  readonly created_at: string;
  readonly updated_at: string;
  readonly recent_orders: readonly RecentOrderItem[];
}

export interface ThemeInstanceSummary {
  readonly id: string;
  readonly store_id: string;
  readonly theme_id: string;
  readonly name: string;
  readonly role: string;
  readonly theme_version: string;
  readonly compatibility_version: string;
  readonly etag?: string | null;
  readonly published_at?: string | null;
  readonly updated_at: string;
  readonly locale: string;
  readonly revision: number;
  readonly tokens: Record<string, unknown>;
  readonly sections: Record<string, unknown>;
  readonly layout: Record<string, unknown>;
  readonly navigation: Record<string, unknown>;
  readonly components: Record<string, unknown>;
}

export interface AdminThemesListResponse {
  readonly items: readonly ThemeInstanceSummary[];
  readonly active_storefront_theme: ThemeConfiguration;
}

export interface UpsertThemeDraftRequest {
  readonly theme_id: string;
  readonly name: string;
  readonly theme_version: string;
  readonly compatibility_version: string;
  readonly locale: string;
  readonly config: {
    readonly tokens: Record<string, unknown>;
    readonly sections: Record<string, unknown>;
    readonly layout: Record<string, unknown>;
    readonly navigation: Record<string, unknown>;
    readonly components: Record<string, unknown>;
    readonly assets: readonly ThemeAsset[];
    readonly responsive: Record<string, unknown>;
  };
  readonly private_metadata?: Record<string, unknown> | null;
}

export interface AdminCreateWebhookSubscriptionRequest {
  readonly installed_app_id: string;
  readonly event_type: string;
  readonly target_url: string;
  readonly description?: string | null;
}

export interface RotateWebhookSecretResponse {
  readonly subscription_id: string;
  readonly signing_secret: string;
  readonly grace_hours: number;
}

export interface WebhookDeliverySummary {
  readonly id: string;
  readonly store_id: string;
  readonly subscription_id: string;
  readonly outbox_event_id: string;
  readonly event_type: string;
  readonly target_url: string;
  readonly status: string;
  readonly attempt_count: number;
  readonly max_attempts: number;
  readonly last_http_status?: number | null;
  readonly last_error_message?: string | null;
  readonly next_retry_at?: string | null;
  readonly delivered_at?: string | null;
  readonly dead_lettered_at?: string | null;
  readonly created_at: string;
}

export interface OnboardingStepView {
  readonly key: string;
  readonly title: string;
  readonly description: string;
  readonly completed: boolean;
  readonly auto_detected: boolean;
  readonly acknowledged: boolean;
  readonly action_path: string;
}

export interface AdminOnboardingStatusView {
  readonly store_id: string;
  readonly completed_steps: number;
  readonly total_steps: number;
  readonly percent_complete: number;
  readonly is_complete: boolean;
  readonly dismissed_at?: string | null;
  readonly completed_at?: string | null;
  readonly steps: readonly OnboardingStepView[];
}

export interface UpdateOnboardingStateRequest {
  readonly acknowledge_step?: string | null;
  readonly unacknowledge_step?: string | null;
  readonly dismissed?: boolean | null;
}

export interface FerqoraClientConfig {
  readonly baseUrl: string;
  readonly publishableKey?: string;
  readonly cartToken?: string;
  readonly bearerToken?: string;
  readonly fetchImpl?: typeof fetch;
}

export interface ManualPaymentConfirmRequest {
  readonly payment_intent_id?: string;
  readonly amount?: Money;
  readonly evidence_reference: string;
  readonly note?: string;
}

export interface ManualPaymentConfirmResponse {
  readonly order_id: string;
  readonly payment_intent_id: string;
  readonly order_status: 'confirmed';
  readonly payment_status: 'paid';
  readonly evidence_reference: string;
  readonly verified_by_staff_id: string;
}

export class FerqoraApiError extends Error {
  public readonly status: number;
  public readonly error: ApiError;

  constructor(status: number, error: ApiError) {
    super(`[${error.code}] ${error.message} (request_id=${error.request_id})`);
    this.name = 'FerqoraApiError';
    this.status = status;
    this.error = error;
  }
}

export class FerqoraClient {
  private readonly baseUrl: string;
  private readonly publishableKey: string | undefined;
  private readonly cartToken: string | undefined;
  private readonly bearerToken: string | undefined;
  private readonly fetchFn: typeof fetch;

  constructor(config: FerqoraClientConfig) {
    this.baseUrl = config.baseUrl.replace(/\/+$/, '');
    this.publishableKey = config.publishableKey;
    this.cartToken = config.cartToken;
    this.bearerToken = config.bearerToken;
    this.fetchFn = config.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));
  }

  private async request<T>(
    method: string,
    path: string,
    options?: {
      body?: unknown;
      idempotencyKey?: string;
      stepUpVerified?: string;
      cartToken?: string;
      bearerToken?: string;
      guestOrderToken?: string;
      headers?: Record<string, string>;
    }
  ): Promise<T> {
    const headers: Record<string, string> = {
      Accept: 'application/json',
      ...(options?.headers ?? {}),
    };
    if (this.publishableKey !== undefined) {
      headers['X-Ferqora-Publishable-Key'] = this.publishableKey;
    }
    const activeCartToken = options?.cartToken ?? this.cartToken;
    if (activeCartToken !== undefined) {
      headers['X-Ferqora-Cart-Token'] = activeCartToken;
    }
    if (options?.guestOrderToken !== undefined) {
      headers['X-Ferqora-Guest-Order-Token'] = options.guestOrderToken;
    }
    const activeBearerToken = options?.bearerToken ?? this.bearerToken;
    if (activeBearerToken !== undefined) {
      headers['Authorization'] = `Bearer ${activeBearerToken}`;
    }
    if (options?.idempotencyKey !== undefined) {
      if (options.idempotencyKey.length < 8 || options.idempotencyKey.length > 255) {
        throw new Error('Idempotency-Key must be between 8 and 255 characters');
      }
      headers['Idempotency-Key'] = options.idempotencyKey;
    }
    if (options?.stepUpVerified !== undefined) {
      headers['X-Step-Up-Verified'] = options.stepUpVerified;
    }
    if (options?.body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }

    const init: RequestInit = {
      method,
      headers,
    };
    if (options?.body !== undefined) {
      init.body = JSON.stringify(options.body);
    }

    const res = await this.fetchFn(`${this.baseUrl}${path}`, init);
    if (res.status === 204) {
      return undefined as T;
    }
    const payload = (await res.json()) as unknown;

    if (!res.ok) {
      throw new FerqoraApiError(res.status, payload as ApiError);
    }
    return payload as T;
  }

  private buildQuery(params?: Record<string, string | number | boolean | undefined>): string {
    if (!params) return '';
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined) {
        qs.set(k, String(v));
      }
    }
    const s = qs.toString();
    return s ? `?${s}` : '';
  }

  // Storefront Operations
  public listProducts(params?: {
    cursor?: string;
    limit?: number;
    q?: string;
    category?: string;
    sort?: StorefrontProductSort;
    locale?: string;
  }): Promise<CursorPage<Product>> {
    const qs = new URLSearchParams();
    if (params?.cursor) qs.set('cursor', params.cursor);
    if (params?.limit) qs.set('limit', String(params.limit));
    if (params?.q) qs.set('q', params.q);
    if (params?.category) qs.set('category', params.category);
    if (params?.sort) qs.set('sort', params.sort);
    if (params?.locale) qs.set('locale', params.locale);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this.request<CursorPage<Product>>('GET', `/storefront/products${suffix}`);
  }

  public getProductByHandle(handle: string, params?: { locale?: string }): Promise<Product> {
    const qs = new URLSearchParams();
    if (params?.locale) qs.set('locale', params.locale);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this.request<Product>('GET', `/storefront/products/${encodeURIComponent(handle)}${suffix}`);
  }

  public async createCart(currency: CurrencyCode, locale = 'en-US'): Promise<Cart> {
    validateCurrencyCode(currency);
    return this.request<Cart>('POST', '/storefront/carts', {
      body: { currency, locale },
    });
  }

  public addCartLine(
    cartId: string,
    variantId: string,
    quantity: number,
    cartToken?: string,
    expectedVersion?: number
  ): Promise<Cart> {
    const body: Record<string, unknown> = { variant_id: variantId, quantity };
    if (expectedVersion !== undefined) body['expected_version'] = expectedVersion;
    const opts: { body: unknown; cartToken?: string } = { body };
    if (cartToken !== undefined) opts.cartToken = cartToken;
    return this.request<Cart>('POST', `/storefront/carts/${encodeURIComponent(cartId)}/lines`, opts);
  }

  public updateCartLine(
    cartId: string,
    lineId: string,
    quantity: number,
    cartToken?: string,
    expectedVersion?: number
  ): Promise<Cart> {
    const body: Record<string, unknown> = { quantity };
    if (expectedVersion !== undefined) body['expected_version'] = expectedVersion;
    const opts: { body: unknown; cartToken?: string } = { body };
    if (cartToken !== undefined) opts.cartToken = cartToken;
    return this.request<Cart>(
      'PATCH',
      `/storefront/carts/${encodeURIComponent(cartId)}/lines/${encodeURIComponent(lineId)}`,
      opts
    );
  }

  public removeCartLine(cartId: string, lineId: string, cartToken?: string): Promise<Cart> {
    const opts: { cartToken?: string } = {};
    if (cartToken !== undefined) opts.cartToken = cartToken;
    return this.request<Cart>(
      'DELETE',
      `/storefront/carts/${encodeURIComponent(cartId)}/lines/${encodeURIComponent(lineId)}`,
      opts
    );
  }

  public applyCoupon(
    cartId: string,
    code: string,
    cartToken?: string,
    expectedVersion?: number
  ): Promise<Cart> {
    const body: Record<string, unknown> = { code };
    if (expectedVersion !== undefined) body['expected_version'] = expectedVersion;
    const opts: { body: unknown; cartToken?: string } = { body };
    if (cartToken !== undefined) opts.cartToken = cartToken;
    return this.request<Cart>(
      'POST',
      `/storefront/carts/${encodeURIComponent(cartId)}/coupons`,
      opts
    );
  }

  public removeCoupon(cartId: string, cartToken?: string): Promise<Cart> {
    const opts: { cartToken?: string } = {};
    if (cartToken !== undefined) opts.cartToken = cartToken;
    return this.request<Cart>(
      'DELETE',
      `/storefront/carts/${encodeURIComponent(cartId)}/coupons`,
      opts
    );
  }

  public quoteCheckout(body: CheckoutQuoteRequest, cartToken?: string): Promise<CheckoutSession> {
    const opts: { body: unknown; cartToken?: string } = { body };
    if (cartToken !== undefined) opts.cartToken = cartToken;
    return this.request<CheckoutSession>('POST', '/storefront/checkouts', opts);
  }

  public quoteShippingOptions(
    body: StorefrontShippingQuoteRequest | Record<string, unknown>,
    cartToken?: string
  ): Promise<StorefrontShippingQuotes> {
    const opts: { body: unknown; cartToken?: string } = { body };
    if (cartToken !== undefined) opts.cartToken = cartToken;
    return this.request<StorefrontShippingQuotes>('POST', '/storefront/shipping/quotes', opts);
  }

  public confirmCheckout(
    checkoutId: string,
    idempotencyKey: string,
    body: CheckoutConfirmRequest,
    cartToken?: string
  ): Promise<CheckoutConfirmResponse> {
    const opts: { body: unknown; idempotencyKey: string; cartToken?: string } = {
      body,
      idempotencyKey,
    };
    if (cartToken !== undefined) opts.cartToken = cartToken;
    return this.request<CheckoutConfirmResponse>(
      'POST',
      `/storefront/checkouts/${encodeURIComponent(checkoutId)}/confirm`,
      opts
    );
  }

  public getStorefrontPaymentConfig(): Promise<StorefrontPaymentConfig> {
    return this.request<StorefrontPaymentConfig>('GET', '/storefront/payments/config');
  }

  public reconcileStorefrontPaymentIntent(paymentIntentId: string): Promise<PaymentIntentStatus> {
    return this.request<PaymentIntentStatus>(
      'POST',
      `/storefront/payments/${encodeURIComponent(paymentIntentId)}/reconcile`
    );
  }

  // Admin Operations
  public adminGetOrder(orderId: string): Promise<Order> {
    return this.request<Order>('GET', `/admin/orders/${encodeURIComponent(orderId)}`);
  }

  public adminListStripeConfigs(): Promise<{ readonly items: readonly StoreStripeConfigView[] }> {
    return this.request<{ readonly items: readonly StoreStripeConfigView[] }>(
      'GET',
      '/admin/settings/payments/stripe'
    );
  }

  public adminUpsertStripeConfig(
    stepUpVerified: string,
    body: UpsertStoreStripeConfigRequest
  ): Promise<StoreStripeConfigView> {
    return this.request<StoreStripeConfigView>('PUT', '/admin/settings/payments/stripe', {
      body,
      stepUpVerified,
    });
  }

  public adminRotateStripeSecrets(
    stepUpVerified: string,
    body: RotateStripeSecretsRequest
  ): Promise<StoreStripeConfigView> {
    return this.request<StoreStripeConfigView>(
      'POST',
      '/admin/settings/payments/stripe/rotate-secrets',
      { body, stepUpVerified }
    );
  }

  public adminRevokeStripeConfig(stepUpVerified: string, mode: StripeMode): Promise<void> {
    return this.request<void>(
      'DELETE',
      `/admin/settings/payments/stripe/${encodeURIComponent(mode)}`,
      { stepUpVerified }
    );
  }

  public adminGetEmailNotificationConfig(): Promise<AdminEmailConfigView> {
    return this.request<AdminEmailConfigView>('GET', '/admin/settings/notifications/email');
  }

  public adminUpsertEmailNotificationConfig(
    stepUpVerified: string,
    body: UpsertEmailConfigRequest
  ): Promise<AdminEmailConfigView> {
    return this.request<AdminEmailConfigView>('PUT', '/admin/settings/notifications/email', {
      body,
      stepUpVerified,
    });
  }

  public adminSendTestEmailNotification(
    idempotencyKey: string,
    stepUpVerified: string,
    body: SendTestEmailRequest
  ): Promise<AdminEmailDeliveryView> {
    return this.request<AdminEmailDeliveryView>(
      'POST',
      '/admin/settings/notifications/email/test',
      { body, idempotencyKey, stepUpVerified }
    );
  }

  public adminListEmailDeliveries(
    query?: { readonly limit?: number }
  ): Promise<{ readonly items: readonly AdminEmailDeliveryView[] }> {
    const qs = query?.limit !== undefined ? `?limit=${encodeURIComponent(String(query.limit))}` : '';
    return this.request<{ readonly items: readonly AdminEmailDeliveryView[] }>(
      'GET',
      `/admin/notifications/email/deliveries${qs}`
    );
  }

  public adminGetOnboardingStatus(): Promise<AdminOnboardingStatusView> {
    return this.request<AdminOnboardingStatusView>('GET', '/admin/onboarding');
  }

  public adminUpdateOnboardingState(
    body: UpdateOnboardingStateRequest
  ): Promise<AdminOnboardingStatusView> {
    return this.request<AdminOnboardingStatusView>('PUT', '/admin/onboarding', { body });
  }

  public getStorefrontThemeLayout(pageKey: string): Promise<StorefrontPublishedLayoutView> {
    return this.request<StorefrontPublishedLayoutView>(
      'GET',
      `/storefront/themes/layouts/${encodeURIComponent(pageKey)}`
    );
  }

  public adminGetThemeLayout(pageKey: string): Promise<ThemePageLayoutView> {
    return this.request<ThemePageLayoutView>(
      'GET',
      `/admin/themes/layouts/${encodeURIComponent(pageKey)}`
    );
  }

  public adminSaveThemeLayoutDraft(
    pageKey: string,
    sections: readonly Record<string, unknown>[]
  ): Promise<ThemePageLayoutView> {
    return this.request<ThemePageLayoutView>(
      'PUT',
      `/admin/themes/layouts/${encodeURIComponent(pageKey)}`,
      { body: { sections } }
    );
  }

  public adminPublishThemeLayout(pageKey: string): Promise<ThemePageLayoutView> {
    return this.request<ThemePageLayoutView>(
      'POST',
      `/admin/themes/layouts/${encodeURIComponent(pageKey)}/publish`
    );
  }

  public adminRollbackThemeLayout(pageKey: string, version: number): Promise<ThemePageLayoutView> {
    return this.request<ThemePageLayoutView>(
      'POST',
      `/admin/themes/layouts/${encodeURIComponent(pageKey)}/revisions/${version}/rollback`
    );
  }

  public adminGetRoutingPolicy(): Promise<InventoryRoutingPolicyView> {
    return this.request<InventoryRoutingPolicyView>('GET', '/admin/inventory/routing-policy');
  }

  public adminUpsertRoutingPolicy(body: {
    readonly strategy: InventoryRoutingStrategy;
    readonly allow_split_shipments: boolean;
    readonly max_splits_per_order: number;
    readonly prefer_single_location_when_possible: boolean;
  }): Promise<InventoryRoutingPolicyView> {
    return this.request<InventoryRoutingPolicyView>('PUT', '/admin/inventory/routing-policy', {
      body,
    });
  }

  public adminListGiftCards(): Promise<{ readonly items: readonly GiftCardView[] }> {
    return this.request<{ readonly items: readonly GiftCardView[] }>('GET', '/admin/gift-cards');
  }

  public adminIssueGiftCard(body: {
    readonly code?: string;
    readonly initial_amount_minor: number;
    readonly currency: string;
    readonly customer_id?: string;
  }): Promise<GiftCardView> {
    return this.request<GiftCardView>('POST', '/admin/gift-cards', { body });
  }

  public adminRedeemGiftCard(
    giftCardId: string,
    body: { readonly amount_minor: number; readonly idempotency_key: string }
  ): Promise<GiftCardRedemptionResult> {
    return this.request<GiftCardRedemptionResult>(
      'POST',
      `/admin/gift-cards/${encodeURIComponent(giftCardId)}/redeem`,
      { body }
    );
  }

  public adminListBulkJobs(): Promise<{ readonly items: readonly BulkJobView[] }> {
    return this.request<{ readonly items: readonly BulkJobView[] }>('GET', '/admin/bulk-jobs');
  }

  public adminCreateBulkJob(body: {
    readonly job_kind: 'catalog_import' | 'inventory_import' | 'customer_import' | 'catalog_export';
    readonly format?: 'csv' | 'json';
    readonly input_payload?: string;
  }): Promise<BulkJobView> {
    return this.request<BulkJobView>('POST', '/admin/bulk-jobs', { body });
  }

  public adminRefreshAnalytics(): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('POST', '/admin/analytics/refresh');
  }

  public adminGetCohortAnalytics(): Promise<{ readonly items: readonly Record<string, unknown>[] }> {
    return this.request<{ readonly items: readonly Record<string, unknown>[] }>(
      'GET',
      '/admin/analytics/cohorts'
    );
  }

  public adminGetFunnelAnalytics(): Promise<{ readonly items: readonly Record<string, unknown>[] }> {
    return this.request<{ readonly items: readonly Record<string, unknown>[] }>(
      'GET',
      '/admin/analytics/funnel'
    );
  }

  public adminGetAdapterConfig(adapterKind: string): Promise<StoreAdapterConfigView> {
    return this.request<StoreAdapterConfigView>(
      'GET',
      `/admin/adapters/${encodeURIComponent(adapterKind)}`
    );
  }

  public adminUpsertAdapterConfig(
    stepUpVerified: string,
    adapterKind: string,
    body: {
      readonly enabled: boolean;
      readonly endpoint_url?: string | null;
      readonly public_identifier?: string | null;
      readonly secret?: string | null;
    }
  ): Promise<StoreAdapterConfigView> {
    return this.request<StoreAdapterConfigView>(
      'PUT',
      `/admin/adapters/${encodeURIComponent(adapterKind)}`,
      { body, stepUpVerified }
    );
  }

  public adminListB2bOrganizations(): Promise<{ readonly items: readonly Record<string, unknown>[] }> {
    return this.request('GET', '/admin/b2b/organizations');
  }

  public adminCreateB2bOrganization(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request('POST', '/admin/b2b/organizations', { body });
  }

  public adminAddB2bMember(
    organizationId: string,
    body: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    return this.request(
      'POST',
      `/admin/b2b/organizations/${encodeURIComponent(organizationId)}/members`,
      { body }
    );
  }

  public adminCreateB2bQuote(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request('POST', '/admin/b2b/quotes', { body });
  }

  public adminConvertB2bQuote(
    quoteId: string,
    customerEmail: string
  ): Promise<Record<string, unknown>> {
    return this.request('POST', `/admin/b2b/quotes/${encodeURIComponent(quoteId)}/convert`, {
      body: { customer_email: customerEmail },
    });
  }

  public adminListBundles(): Promise<{ readonly items: readonly Record<string, unknown>[] }> {
    return this.request('GET', '/admin/catalog/bundles');
  }

  public adminUpsertBundle(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request('PUT', '/admin/catalog/bundles', { body });
  }

  public adminReserveBundleInventory(
    parentVariantId: string,
    quantity: number
  ): Promise<Record<string, unknown>> {
    return this.request('POST', '/admin/inventory/bundles/reserve', {
      body: { parent_variant_id: parentVariantId, quantity },
    });
  }

  public adminRegisterWasmHook(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request('POST', '/admin/extensions/wasm-hooks', { body });
  }

  public adminExecuteWasmHook(
    hookId: string,
    arg0: number,
    arg1: number
  ): Promise<Record<string, unknown>> {
    return this.request('POST', `/admin/extensions/wasm-hooks/${encodeURIComponent(hookId)}/execute`, {
      body: { arg0, arg1 },
    });
  }

  public adminCreatePosRegister(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request('POST', '/admin/pos/registers', { body });
  }

  public adminOpenPosShift(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request('POST', '/admin/pos/shifts', { body });
  }

  public adminSyncPosOffline(
    shiftId: string,
    items: readonly Record<string, unknown>[]
  ): Promise<Record<string, unknown>> {
    return this.request('POST', `/admin/pos/shifts/${encodeURIComponent(shiftId)}/offline-sync`, {
      body: { items },
    });
  }

  public adminClosePosShift(
    shiftId: string,
    countedCashMinor: number
  ): Promise<Record<string, unknown>> {
    return this.request('POST', `/admin/pos/shifts/${encodeURIComponent(shiftId)}/close`, {
      body: { counted_cash_minor: countedCashMinor },
    });
  }

  public adminUpsertSsoProvider(
    stepUpVerified: string,
    body: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    return this.request('PUT', '/admin/enterprise/sso-providers', { body, stepUpVerified });
  }

  public adminScimUpsertUser(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request('POST', '/admin/enterprise/scim/users', { body });
  }

  public adminIssueEInvoice(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request('POST', '/admin/tax/einvoices', { body });
  }

  public adminUpsertSiemSink(
    stepUpVerified: string,
    sinkKind: string,
    body: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    return this.request(
      'PUT',
      `/admin/enterprise/siem/sinks/${encodeURIComponent(sinkKind)}`,
      { body, stepUpVerified }
    );
  }

  public async adminExportSiemAuditNdjson(): Promise<string> {
    const headers: Record<string, string> = { Accept: 'application/x-ndjson' };
    if (this.bearerToken !== undefined) {
      headers['Authorization'] = `Bearer ${this.bearerToken}`;
    }
    const res = await this.fetchFn(`${this.baseUrl}/admin/enterprise/siem/audit-export`, {
      method: 'GET',
      headers,
    });
    if (!res.ok) {
      throw new FerqoraApiError(res.status, (await res.json()) as ApiError);
    }
    return res.text();
  }

  public async queryStorefrontGraphqlV2(query: string): Promise<Record<string, unknown>> {
    const rootUrl = this.baseUrl.replace(/\/api\/v1\/?$/, '');
    const headers: Record<string, string> = {
      Accept: 'application/json',
      'Content-Type': 'application/json',
    };
    if (this.publishableKey !== undefined) {
      headers['X-Ferqora-Publishable-Key'] = this.publishableKey;
    }
    const res = await this.fetchFn(`${rootUrl}/api/v2/storefront/graphql`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ query }),
    });
    const payload = (await res.json()) as Record<string, unknown>;
    if (!res.ok) {
      throw new FerqoraApiError(res.status, payload as unknown as ApiError);
    }
    return payload;
  }

  public adminCaptureStripePayment(
    orderId: string,
    idempotencyKey: string,
    stepUpVerified: string,
    body: { readonly payment_intent_id: string; readonly amount?: Money }
  ): Promise<PaymentIntentStatus> {
    return this.request<PaymentIntentStatus>(
      'POST',
      `/admin/orders/${encodeURIComponent(orderId)}/payments/capture`,
      { body, idempotencyKey, stepUpVerified }
    );
  }

  public adminCancelStripePayment(
    orderId: string,
    idempotencyKey: string,
    stepUpVerified: string,
    body: { readonly payment_intent_id: string; readonly reason: string }
  ): Promise<PaymentIntentStatus> {
    return this.request<PaymentIntentStatus>(
      'POST',
      `/admin/orders/${encodeURIComponent(orderId)}/payments/cancel`,
      { body, idempotencyKey, stepUpVerified }
    );
  }

  public adminConfirmManualPayment(
    orderId: string,
    idempotencyKey: string,
    stepUpVerified: string,
    body: ManualPaymentConfirmRequest
  ): Promise<ManualPaymentConfirmResponse> {
    return this.request<ManualPaymentConfirmResponse>(
      'POST',
      `/admin/orders/${encodeURIComponent(orderId)}/payments/manual-confirm`,
      { body, idempotencyKey, stepUpVerified }
    );
  }

  public async adminCreateRefund(
    orderId: string,
    idempotencyKey: string,
    stepUpVerified: string,
    body: CreateRefundRequest
  ): Promise<Refund> {
    assertValidMoney(body.amount);
    return this.request<Refund>('POST', `/admin/orders/${encodeURIComponent(orderId)}/refunds`, {
      body,
      idempotencyKey,
      stepUpVerified,
    });
  }

  public adminCreateFulfillment(
    orderId: string,
    idempotencyKey: string,
    body: CreateFulfillmentRequest
  ): Promise<Fulfillment> {
    return this.request<Fulfillment>(
      'POST',
      `/admin/orders/${encodeURIComponent(orderId)}/fulfillments`,
      { body, idempotencyKey }
    );
  }

  public adminCreatePriceList(
    idempotencyKey: string,
    body: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('POST', '/admin/price-lists', {
      body,
      idempotencyKey,
    });
  }

  public async adminUpsertPriceEntry(
    listId: string,
    idempotencyKey: string,
    body: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    if (typeof body['currency'] === 'string') {
      validateCurrencyCode(body['currency']);
    }
    return this.request<Record<string, unknown>>(
      'POST',
      `/admin/price-lists/${encodeURIComponent(listId)}/prices`,
      { body, idempotencyKey }
    );
  }

  public async adminPreviewPricing(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (typeof body['currency'] === 'string') {
      validateCurrencyCode(body['currency']);
    }
    return this.request<Record<string, unknown>>('POST', '/admin/pricing/preview', { body });
  }

  public adminCreatePromotion(
    idempotencyKey: string,
    body: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('POST', '/admin/promotions', {
      body,
      idempotencyKey,
    });
  }

  public adminUpdatePromotion(
    promotionId: string,
    body: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      'PATCH',
      `/admin/promotions/${encodeURIComponent(promotionId)}`,
      { body }
    );
  }

  public adminListShippingZones(): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('GET', '/admin/shipping/zones');
  }

  public adminCreateShippingZone(
    idempotencyKey: string,
    body: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('POST', '/admin/shipping/zones', {
      body,
      idempotencyKey,
    });
  }

  public adminUpdateShippingZone(
    zoneId: string,
    body: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      'PATCH',
      `/admin/shipping/zones/${encodeURIComponent(zoneId)}`,
      { body }
    );
  }

  public adminCreateShippingMethod(
    idempotencyKey: string,
    body: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('POST', '/admin/shipping/methods', {
      body,
      idempotencyKey,
    });
  }

  public adminUpdateShippingMethod(
    methodId: string,
    body: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      'PATCH',
      `/admin/shipping/methods/${encodeURIComponent(methodId)}`,
      { body }
    );
  }

  public async adminCreateShippingRate(
    idempotencyKey: string,
    body: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    if (typeof body['currency'] === 'string') {
      validateCurrencyCode(body['currency']);
    }
    return this.request<Record<string, unknown>>('POST', '/admin/shipping/rates', {
      body,
      idempotencyKey,
    });
  }

  public adminUpdateShippingRate(
    rateId: string,
    body: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      'PATCH',
      `/admin/shipping/rates/${encodeURIComponent(rateId)}`,
      { body }
    );
  }

  // ---------------------------------------------------------------------------
  // Admin Tax API (P3-05)
  // ---------------------------------------------------------------------------

  public adminListTaxZones(): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('GET', '/admin/tax/zones');
  }

  public adminCreateTaxZone(
    body: Record<string, unknown>,
    idempotencyKey: string
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('POST', '/admin/tax/zones', {
      body,
      idempotencyKey,
    });
  }

  public adminUpdateTaxZone(
    zoneId: string,
    body: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      'PATCH',
      `/admin/tax/zones/${encodeURIComponent(zoneId)}`,
      { body }
    );
  }

  public adminListTaxRules(): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('GET', '/admin/tax/rules');
  }

  public adminCreateTaxRule(
    body: Record<string, unknown>,
    idempotencyKey: string
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('POST', '/admin/tax/rules', {
      body,
      idempotencyKey,
    });
  }

  public adminUpdateTaxRule(
    ruleId: string,
    body: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      'PATCH',
      `/admin/tax/rules/${encodeURIComponent(ruleId)}`,
      { body }
    );
  }

  public adminCreateTaxExemption(
    body: Record<string, unknown>,
    idempotencyKey: string
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('POST', '/admin/tax/exemptions', {
      body,
      idempotencyKey,
    });
  }

  public async adminPreviewTax(
    body: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    if (typeof body['currency'] === 'string') {
      validateCurrencyCode(body['currency']);
    }
    return this.request<Record<string, unknown>>('POST', '/admin/tax/preview', { body });
  }

  // ---------------------------------------------------------------------------
  // Admin Inventory, Fulfillment, Returns & Cycle Counts API (P3-06)
  // ---------------------------------------------------------------------------

  public adminListInventoryLocations(): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('GET', '/admin/inventory/locations');
  }

  public adminCreateInventoryLocation(
    body: Record<string, unknown>,
    idempotencyKey: string
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('POST', '/admin/inventory/locations', {
      body,
      idempotencyKey,
    });
  }

  public adminUpdateInventoryLocation(
    locationId: string,
    body: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      'PATCH',
      `/admin/inventory/locations/${encodeURIComponent(locationId)}`,
      { body }
    );
  }

  public adminListStockLevels(): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('GET', '/admin/inventory/stock');
  }

  public adminListStockMovements(): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('GET', '/admin/inventory/movements');
  }

  public adminListFulfillments(): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('GET', '/admin/fulfillments');
  }

  public adminCreateFulfillmentOrder(
    body: Record<string, unknown>,
    idempotencyKey: string
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('POST', '/admin/fulfillments', {
      body,
      idempotencyKey,
    });
  }

  public adminUpdateFulfillmentOrder(
    fulfillmentId: string,
    body: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      'PATCH',
      `/admin/fulfillments/${encodeURIComponent(fulfillmentId)}`,
      { body }
    );
  }

  public adminCreateShipment(
    fulfillmentId: string,
    body: Record<string, unknown>,
    idempotencyKey: string
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      'POST',
      `/admin/fulfillments/${encodeURIComponent(fulfillmentId)}/shipments`,
      { body, idempotencyKey }
    );
  }

  public adminListReturns(): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('GET', '/admin/returns');
  }

  public adminCreateReturnRequest(
    body: Record<string, unknown>,
    idempotencyKey: string
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('POST', '/admin/returns', {
      body,
      idempotencyKey,
    });
  }

  public adminUpdateReturn(
    returnId: string,
    body: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      'PATCH',
      `/admin/returns/${encodeURIComponent(returnId)}`,
      { body }
    );
  }

  public adminInspectReturnLine(
    returnId: string,
    body: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      'POST',
      `/admin/returns/${encodeURIComponent(returnId)}/inspect`,
      { body }
    );
  }

  public adminRequestReturnRefund(
    returnId: string,
    body: Record<string, unknown>,
    idempotencyKey: string
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      'POST',
      `/admin/returns/${encodeURIComponent(returnId)}/refund`,
      { body, idempotencyKey }
    );
  }

  public adminListCycleCounts(): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('GET', '/admin/inventory/cycle-counts');
  }

  public adminCreateCycleCount(
    body: Record<string, unknown>,
    idempotencyKey: string
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('POST', '/admin/inventory/cycle-counts', {
      body,
      idempotencyKey,
    });
  }

  public adminSubmitCycleCount(
    countId: string,
    body: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      'POST',
      `/admin/inventory/cycle-counts/${encodeURIComponent(countId)}/submit`,
      { body }
    );
  }

  public adminApproveCycleCount(
    countId: string,
    body: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      'POST',
      `/admin/inventory/cycle-counts/${encodeURIComponent(countId)}/approve`,
      { body }
    );
  }

  // ---------------------------------------------------------------------------
  // P3-08 Full Contract Parity — Storefront, Admin & Integration Methods
  // ---------------------------------------------------------------------------

  public listCategories(params?: { limit?: number }): Promise<{ readonly items: readonly Category[] }> {
    return this.request<{ readonly items: readonly Category[] }>(
      'GET',
      `/storefront/categories${this.buildQuery({ limit: params?.limit })}`
    );
  }

  public getCart(cartId: string, cartToken?: string): Promise<Cart> {
    const opts: { cartToken?: string } = {};
    if (cartToken !== undefined) opts.cartToken = cartToken;
    return this.request<Cart>('GET', `/storefront/carts/${encodeURIComponent(cartId)}`, opts);
  }

  public getCheckout(checkoutId: string, cartToken?: string): Promise<CheckoutSession> {
    const opts: { cartToken?: string } = {};
    if (cartToken !== undefined) opts.cartToken = cartToken;
    return this.request<CheckoutSession>(
      'GET',
      `/storefront/checkouts/${encodeURIComponent(checkoutId)}`,
      opts
    );
  }

  public lookupGuestOrder(orderNumber: string, token: string): Promise<Order> {
    // Send guest lookup token via X-Ferqora-Guest-Order-Token header so raw tokens stay out of URLs and logs.
    return this.request<Order>(
      'GET',
      `/storefront/orders/lookup${this.buildQuery({ order_number: orderNumber })}`,
      { guestOrderToken: token }
    );
  }

  public adminGetStore(): Promise<StoreAdminView> {
    return this.request<StoreAdminView>('GET', '/admin/store');
  }

  public async adminUpdateStore(
    stepUpVerified: string,
    body: UpdateStoreSettingsRequest
  ): Promise<StoreAdminView> {
    if (body.default_currency !== undefined) {
      validateCurrencyCode(body.default_currency);
    }
    return this.request<StoreAdminView>('PATCH', '/admin/store', { body, stepUpVerified });
  }

  public adminListProducts(params?: {
    limit?: number;
    status?: ProductStatus;
  }): Promise<CursorPage<Product>> {
    return this.request<CursorPage<Product>>(
      'GET',
      `/admin/products${this.buildQuery({ limit: params?.limit, status: params?.status })}`
    );
  }

  public adminCreateProduct(
    idempotencyKey: string,
    body: Record<string, unknown>
  ): Promise<Product> {
    return this.request<Product>('POST', '/admin/products', { body, idempotencyKey });
  }

  public adminGetProduct(productId: string): Promise<Product> {
    return this.request<Product>('GET', `/admin/products/${encodeURIComponent(productId)}`);
  }

  public adminUpdateProduct(
    productId: string,
    body: Record<string, unknown>
  ): Promise<Product> {
    return this.request<Product>('PATCH', `/admin/products/${encodeURIComponent(productId)}`, {
      body,
    });
  }

  public adminAddProductMedia(
    productId: string,
    body: AddProductMediaRequest
  ): Promise<{ readonly media_id: string }> {
    return this.request<{ readonly media_id: string }>(
      'POST',
      `/admin/products/${encodeURIComponent(productId)}/media`,
      { body }
    );
  }

  public adminSetProductAttributes(
    productId: string,
    body: SetProductAttributesRequest
  ): Promise<void> {
    return this.request<void>(
      'PUT',
      `/admin/products/${encodeURIComponent(productId)}/attributes`,
      { body }
    );
  }

  public adminAssociateProductCategories(
    productId: string,
    body: AssociateProductCategoriesRequest
  ): Promise<void> {
    return this.request<void>(
      'POST',
      `/admin/products/${encodeURIComponent(productId)}/categories`,
      { body }
    );
  }

  public adminListInventoryBalances(params?: {
    limit?: number;
  }): Promise<{ readonly items: readonly InventoryBalance[] }> {
    return this.request<{ readonly items: readonly InventoryBalance[] }>(
      'GET',
      `/admin/inventory/balances${this.buildQuery({ limit: params?.limit })}`
    );
  }

  public adminAdjustInventory(
    idempotencyKey: string,
    body: AdjustInventoryRequest
  ): Promise<InventoryBalance> {
    return this.request<InventoryBalance>('POST', '/admin/inventory/adjustments', {
      body,
      idempotencyKey,
    });
  }

  public adminListReconciliationExceptions(params?: {
    order_id?: string;
    limit?: number;
  }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      'GET',
      `/admin/inventory/reconciliation-exceptions${this.buildQuery({
        order_id: params?.order_id,
        limit: params?.limit,
      })}`
    );
  }

  public adminListOrders(params?: { limit?: number }): Promise<CursorPage<Order>> {
    return this.request<CursorPage<Order>>(
      'GET',
      `/admin/orders${this.buildQuery({ limit: params?.limit })}`
    );
  }

  public adminCancelOrder(
    orderId: string,
    idempotencyKey: string,
    reason: string
  ): Promise<Order> {
    return this.request<Order>('POST', `/admin/orders/${encodeURIComponent(orderId)}/cancel`, {
      body: { reason },
      idempotencyKey,
    });
  }

  public adminCreateOrderReturn(
    orderId: string,
    idempotencyKey: string,
    body: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      'POST',
      `/admin/orders/${encodeURIComponent(orderId)}/returns`,
      { body, idempotencyKey }
    );
  }

  public adminGetFulfillmentOrder(fulfillmentId: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      'GET',
      `/admin/fulfillments/${encodeURIComponent(fulfillmentId)}`
    );
  }

  public adminUpdateShipment(
    fulfillmentId: string,
    shipmentId: string,
    body: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      'PATCH',
      `/admin/fulfillments/${encodeURIComponent(fulfillmentId)}/shipments/${encodeURIComponent(shipmentId)}`,
      { body }
    );
  }

  public adminGetReturn(returnId: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      'GET',
      `/admin/returns/${encodeURIComponent(returnId)}`
    );
  }

  public adminReconcileRefundOutcome(
    refundId: string,
    idempotencyKey: string,
    body: ReconcileRefundRequest
  ): Promise<Refund> {
    return this.request<Refund>('POST', `/admin/refunds/${encodeURIComponent(refundId)}/reconcile`, {
      body,
      idempotencyKey,
    });
  }

  public adminListPriceLists(params?: { limit?: number }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      'GET',
      `/admin/price-lists${this.buildQuery({ limit: params?.limit })}`
    );
  }

  public adminListPricesForList(listId: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      'GET',
      `/admin/price-lists/${encodeURIComponent(listId)}/prices`
    );
  }

  public adminListPromotions(params?: { limit?: number }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      'GET',
      `/admin/promotions${this.buildQuery({ limit: params?.limit })}`
    );
  }

  public adminAnonymizeCustomer(
    customerId: string,
    idempotencyKey: string
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      'POST',
      `/admin/customers/${encodeURIComponent(customerId)}/anonymize`,
      { idempotencyKey }
    );
  }

  public adminListAuditEvents(params?: {
    limit?: number;
  }): Promise<CursorPage<Record<string, unknown>>> {
    return this.request<CursorPage<Record<string, unknown>>>(
      'GET',
      `/admin/audit-events${this.buildQuery({ limit: params?.limit })}`
    );
  }

  // ---------------------------------------------------------------------------
  // Scoped Integrations API (/api/v1/integrations/*)
  // ---------------------------------------------------------------------------

  public integrationListOrders(params?: { limit?: number }): Promise<CursorPage<Order>> {
    return this.request<CursorPage<Order>>(
      'GET',
      `/integrations/orders${this.buildQuery({ limit: params?.limit })}`
    );
  }

  public integrationCreateFulfillment(
    orderId: string,
    idempotencyKey: string,
    body: CreateFulfillmentRequest
  ): Promise<Fulfillment> {
    return this.request<Fulfillment>(
      'POST',
      `/integrations/orders/${encodeURIComponent(orderId)}/fulfillments`,
      { body, idempotencyKey }
    );
  }

  public integrationSyncInventoryBalance(
    idempotencyKey: string,
    body: SyncInventoryBalanceRequest
  ): Promise<InventoryBalance> {
    return this.request<InventoryBalance>('PUT', '/integrations/inventory/balances', {
      body,
      idempotencyKey,
    });
  }

  // ---------------------------------------------------------------------------
  // P4-01 Staff Authentication & TOTP MFA API
  // ---------------------------------------------------------------------------

  public adminLogin(body: AdminLoginRequest): Promise<AdminLoginResponse> {
    return this.request<AdminLoginResponse>('POST', '/admin/auth/login', { body });
  }

  public adminVerifyMfa(
    body: AdminMfaVerifyRequest,
    challengeOrSessionToken?: string
  ): Promise<AdminMfaVerifyResponse> {
    const opts: { body: AdminMfaVerifyRequest; bearerToken?: string } = { body };
    if (challengeOrSessionToken !== undefined) {
      opts.bearerToken = challengeOrSessionToken;
    }
    return this.request<AdminMfaVerifyResponse>('POST', '/admin/auth/mfa/verify', opts);
  }

  // ---------------------------------------------------------------------------
  // P4-02 Storefront Theme, Extension Apps & Outbound Webhook Subscriptions API
  // ---------------------------------------------------------------------------

  public storefrontGetActiveTheme(params?: { locale?: string }): Promise<ThemeConfiguration> {
    return this.request<ThemeConfiguration>(
      'GET',
      `/storefront/theme${this.buildQuery({ locale: params?.locale })}`
    );
  }

  /**
   * Conditional theme fetch honoring HTTP `If-None-Match` / `304 Not Modified` ETag caching.
   */
  public async storefrontGetActiveThemeWithCache(params?: {
    locale?: string;
    ifNoneMatch?: string;
  }): Promise<
    | { readonly notModified: true; readonly etag: string | null }
    | { readonly notModified: false; readonly theme: ThemeConfiguration; readonly etag: string | null }
  > {
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (this.publishableKey !== undefined) {
      headers['X-Ferqora-Publishable-Key'] = this.publishableKey;
    }
    if (params?.ifNoneMatch) {
      headers['If-None-Match'] = params.ifNoneMatch;
    }
    const res = await this.fetchFn(
      `${this.baseUrl}/storefront/theme${this.buildQuery({ locale: params?.locale })}`,
      { method: 'GET', headers, cache: 'no-cache' }
    );
    const etag = res.headers.get('etag');
    if (res.status === 304) {
      return { notModified: true, etag };
    }
    const payload = (await res.json()) as unknown;
    if (!res.ok) {
      throw new FerqoraApiError(res.status, payload as ApiError);
    }
    return { notModified: false, theme: payload as ThemeConfiguration, etag };
  }

  public async storefrontGetSitemapXml(): Promise<string> {
    const headers: Record<string, string> = { Accept: 'application/xml' };
    if (this.publishableKey !== undefined) {
      headers['X-Ferqora-Publishable-Key'] = this.publishableKey;
    }
    const res = await this.fetchFn(`${this.baseUrl}/storefront/sitemap.xml`, {
      method: 'GET',
      headers,
    });
    const text = await res.text();
    if (!res.ok) {
      throw new FerqoraApiError(res.status, {
        code: 'SITEMAP_FETCH_FAILED',
        message: text || `HTTP ${res.status}`,
        request_id: res.headers.get('x-request-id') ?? '',
      });
    }
    return text;
  }

  public adminListInstalledApps(params?: {
    limit?: number;
  }): Promise<{ readonly items: readonly InstalledApp[] }> {
    return this.request<{ readonly items: readonly InstalledApp[] }>(
      'GET',
      `/admin/apps${this.buildQuery({ limit: params?.limit })}`
    );
  }

  public adminInstallApp(
    idempotencyKey: string,
    stepUpVerified: string,
    body: InstallAppRequest
  ): Promise<InstalledApp> {
    return this.request<InstalledApp>('POST', '/admin/apps', {
      body,
      idempotencyKey,
      stepUpVerified,
    });
  }

  public integrationListWebhookSubscriptions(params?: {
    limit?: number;
  }): Promise<{ readonly items: readonly WebhookSubscription[] }> {
    return this.request<{ readonly items: readonly WebhookSubscription[] }>(
      'GET',
      `/integrations/webhooks/subscriptions${this.buildQuery({ limit: params?.limit })}`
    );
  }

  public integrationCreateWebhookSubscription(
    idempotencyKey: string,
    body: CreateWebhookSubscriptionRequest
  ): Promise<WebhookSubscription> {
    return this.request<WebhookSubscription>('POST', '/integrations/webhooks/subscriptions', {
      body,
      idempotencyKey,
    });
  }

  // ---------------------------------------------------------------------------
  // P4-03 Merchant Admin Dashboard APIs
  // ---------------------------------------------------------------------------

  public adminGetMe(): Promise<AdminMeResponse> {
    return this.request<AdminMeResponse>('GET', '/admin/auth/me');
  }

  public adminLogout(): Promise<void> {
    return this.request<void>('POST', '/admin/auth/logout');
  }

  public adminGetAnalyticsOverview(params?: {
    range?: 'today' | '7d' | '30d' | '90d';
    from?: string;
    to?: string;
  }): Promise<AdminAnalyticsOverviewResponse> {
    return this.request<AdminAnalyticsOverviewResponse>(
      'GET',
      `/admin/analytics/overview${this.buildQuery({
        range: params?.range,
        from: params?.from,
        to: params?.to,
      })}`
    );
  }

  public adminListCategories(params?: {
    limit?: number;
  }): Promise<{ readonly items: readonly AdminCategoryItem[] }> {
    return this.request<{ readonly items: readonly AdminCategoryItem[] }>(
      'GET',
      `/admin/categories${this.buildQuery({ limit: params?.limit })}`
    );
  }

  public adminCreateCategory(body: CreateAdminCategoryRequest): Promise<AdminCategoryItem> {
    return this.request<AdminCategoryItem>('POST', '/admin/categories', { body });
  }

  public adminListCustomers(params?: {
    limit?: number;
    search?: string;
  }): Promise<{ readonly items: readonly AdminCustomerListItem[] }> {
    return this.request<{ readonly items: readonly AdminCustomerListItem[] }>(
      'GET',
      `/admin/customers${this.buildQuery({
        limit: params?.limit,
        search: params?.search,
      })}`
    );
  }

  public adminGetCustomer(customerId: string): Promise<AdminCustomerDetailResponse> {
    return this.request<AdminCustomerDetailResponse>(
      'GET',
      `/admin/customers/${encodeURIComponent(customerId)}`
    );
  }

  public adminListThemes(params?: { limit?: number }): Promise<AdminThemesListResponse> {
    return this.request<AdminThemesListResponse>(
      'GET',
      `/admin/themes${this.buildQuery({ limit: params?.limit })}`
    );
  }

  public adminUpsertThemeDraft(body: UpsertThemeDraftRequest): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('PUT', '/admin/themes', { body });
  }

  public adminPublishTheme(themeId: string): Promise<ThemeConfiguration> {
    return this.request<ThemeConfiguration>(
      'POST',
      `/admin/themes/${encodeURIComponent(themeId)}/publish`
    );
  }

  public adminUnpublishTheme(themeId: string): Promise<{ readonly id: string; readonly role: string }> {
    return this.request<{ readonly id: string; readonly role: string }>(
      'POST',
      `/admin/themes/${encodeURIComponent(themeId)}/unpublish`
    );
  }

  public adminUpdateAppStatus(
    appId: string,
    status: 'active' | 'disabled' | 'revoked',
    stepUpVerified: string
  ): Promise<{ readonly id: string; readonly status: string }> {
    return this.request<{ readonly id: string; readonly status: string }>(
      'PATCH',
      `/admin/apps/${encodeURIComponent(appId)}/status`,
      { body: { status }, stepUpVerified }
    );
  }

  public adminListWebhookSubscriptions(params?: {
    limit?: number;
  }): Promise<{ readonly items: readonly WebhookSubscription[] }> {
    return this.request<{ readonly items: readonly WebhookSubscription[] }>(
      'GET',
      `/admin/webhooks/subscriptions${this.buildQuery({ limit: params?.limit })}`
    );
  }

  public adminCreateWebhookSubscription(
    idempotencyKey: string,
    body: AdminCreateWebhookSubscriptionRequest
  ): Promise<WebhookSubscription> {
    return this.request<WebhookSubscription>('POST', '/admin/webhooks/subscriptions', {
      body,
      idempotencyKey,
    });
  }

  public adminRotateWebhookSecret(
    subscriptionId: string,
    stepUpVerified: string,
    graceHours = 24
  ): Promise<RotateWebhookSecretResponse> {
    return this.request<RotateWebhookSecretResponse>(
      'POST',
      `/admin/webhooks/subscriptions/${encodeURIComponent(subscriptionId)}/rotate-secret`,
      { body: { grace_hours: graceHours }, stepUpVerified }
    );
  }

  public adminListWebhookDeliveries(params?: {
    status?: string;
    limit?: number;
  }): Promise<{ readonly items: readonly WebhookDeliverySummary[] }> {
    return this.request<{ readonly items: readonly WebhookDeliverySummary[] }>(
      'GET',
      `/admin/webhooks/deliveries${this.buildQuery({
        status: params?.status,
        limit: params?.limit,
      })}`
    );
  }

  public adminRedriveWebhookDelivery(
    deliveryId: string
  ): Promise<{ readonly id: string; readonly status: string; readonly redriven: boolean }> {
    return this.request<{ readonly id: string; readonly status: string; readonly redriven: boolean }>(
      'POST',
      `/admin/webhooks/deliveries/${encodeURIComponent(deliveryId)}/redrive`
    );
  }

  // ---------------------------------------------------------------------------
  // P5-12B Global Geography Registry & Central Market-Access Methods
  // ---------------------------------------------------------------------------

  public listGeographyCountries(params?: {
    locale?: string;
    include_historical?: boolean;
    search?: string;
  }): Promise<{
    readonly dataset_version: string;
    readonly source: string;
    readonly license: string;
    readonly retrieved_date: string;
    readonly locale: string;
    readonly count: number;
    readonly items: readonly Record<string, unknown>[];
    readonly historical_and_special?: readonly HistoricalCountryMetadata[] | null;
  }> {
    return this.request(
      'GET',
      `/geography/countries${this.buildQuery({
        locale: params?.locale,
        include_historical: params?.include_historical ? 'true' : undefined,
        search: params?.search,
      })}`
    );
  }

  public listGeographySubdivisions(
    countryCode: string,
    params?: { locale?: string; parent_code?: string }
  ): Promise<GeographySubdivisionsResponse> {
    assertValidCountryCode(countryCode);
    return this.request<GeographySubdivisionsResponse>(
      'GET',
      `/geography/countries/${encodeURIComponent(countryCode)}/subdivisions${this.buildQuery({
        locale: params?.locale,
        parent_code: params?.parent_code,
      })}`
    );
  }

  public validateStorefrontAddress(address: Address): Promise<Record<string, unknown>> {
    assertValidCountryCode(address.country_code);
    return this.request<Record<string, unknown>>('POST', '/storefront/addresses/validate', {
      body: address,
    });
  }

  public updateCartDestination(
    cartId: string,
    body: {
      readonly country_code: string;
      readonly subdivision_code?: string | null;
      readonly expected_version?: number | null;
    },
    cartToken?: string
  ): Promise<Cart> {
    assertValidCountryCode(body.country_code);
    return this.request<Cart>(
      'PATCH',
      `/storefront/carts/${encodeURIComponent(cartId)}/destination`,
      cartToken ? { body, cartToken } : { body }
    );
  }

  public evaluateStorefrontMarketAccess(body: {
    readonly country_code: string;
    readonly subdivision_code?: string | null;
    readonly product_id?: string | null;
    readonly variant_id?: string | null;
    readonly product_kind?: ProductKind | null;
  }): Promise<StorefrontMarketAccessDecision> {
    assertValidCountryCode(body.country_code);
    return this.request<StorefrontMarketAccessDecision>(
      'POST',
      '/storefront/market-access/evaluate',
      { body }
    );
  }

  public adminListPlatformCountryReadiness(params?: {
    state?: CountryReadinessState;
    search?: string;
  }): Promise<PlatformReadinessSummary> {
    return this.request<PlatformReadinessSummary>(
      'GET',
      `/admin/markets/platform-readiness${this.buildQuery({
        state: params?.state,
        search: params?.search,
      })}`
    );
  }

  public adminAttemptPlatformReadinessMutation(
    countryCode: string,
    body: { readonly readiness_state: CountryReadinessState; readonly owner_authorization_ref?: string | null }
  ): Promise<never> {
    assertValidCountryCode(countryCode);
    return this.request<never>(
      'PUT',
      `/admin/markets/platform-readiness/${encodeURIComponent(countryCode)}`,
      { body }
    );
  }

  public adminGetMerchantMarketPolicy(): Promise<{
    readonly configured: boolean;
    readonly policy: MerchantSalesRegionPolicy | null;
  }> {
    return this.request('GET', '/admin/markets/policy');
  }

  public adminUpsertMerchantMarketPolicy(
    body: MerchantSalesRegionPolicyInput,
    stepUpVerified: string
  ): Promise<MerchantSalesRegionPolicy> {
    for (const c of body.allowed_countries ?? []) assertValidCountryCode(c);
    for (const c of body.blocked_countries ?? []) assertValidCountryCode(c);
    return this.request<MerchantSalesRegionPolicy>('PUT', '/admin/markets/policy', {
      body,
      stepUpVerified,
    });
  }

  public adminListProductMarketRestrictions(): Promise<{
    readonly items: readonly ProductMarketRestriction[];
  }> {
    return this.request('GET', '/admin/markets/product-restrictions');
  }

  public adminUpsertProductMarketRestriction(
    body: ProductMarketRestrictionInput
  ): Promise<ProductMarketRestriction> {
    for (const c of body.allowed_countries ?? []) assertValidCountryCode(c);
    for (const c of body.blocked_countries ?? []) assertValidCountryCode(c);
    return this.request<ProductMarketRestriction>('PUT', '/admin/markets/product-restrictions', {
      body,
    });
  }

  public adminDeleteProductMarketRestriction(id: string): Promise<void> {
    return this.request<void>('DELETE', `/admin/markets/product-restrictions/${encodeURIComponent(id)}`);
  }

  public adminEvaluateMarketAccess(body: {
    readonly country_code: string;
    readonly subdivision_code?: string | null;
    readonly product_id?: string | null;
    readonly variant_id?: string | null;
    readonly product_kind?: ProductKind | null;
    readonly simulated_satisfied_conditions?: readonly string[];
  }): Promise<MarketAccessDecision> {
    assertValidCountryCode(body.country_code);
    return this.request<MarketAccessDecision>('POST', '/admin/markets/evaluate', { body });
  }

  public adminListMarketAccessAudits(params?: {
    limit?: number;
  }): Promise<{ readonly items: readonly MarketAccessAuditEntry[] }> {
    return this.request(
      'GET',
      `/admin/markets/audits${this.buildQuery({ limit: params?.limit })}`
    );
  }

  // --- P5-12C: Global Tax & Payment Provider Architecture ---

  public adminListTaxProviders(): Promise<{
    readonly capability_version: string;
    readonly default_provider_id: string;
    readonly configured_providers: readonly TaxProviderConfigView[];
  }> {
    return this.request('GET', '/admin/tax/providers');
  }

  public adminUpsertTaxProvider(
    providerId: string,
    body: UpsertTaxProviderConfigInput,
    stepUpVerified: string
  ): Promise<TaxProviderConfigView> {
    return this.request<TaxProviderConfigView>(
      'PUT',
      `/admin/tax/providers/${encodeURIComponent(providerId)}`,
      { body, stepUpVerified }
    );
  }

  public adminListTaxJurisdictions(): Promise<{
    readonly active_jurisdictions_count: number;
    readonly items: readonly TaxJurisdictionConfigView[];
  }> {
    return this.request('GET', '/admin/tax/jurisdictions');
  }

  public adminUpsertTaxJurisdiction(
    countryCode: string,
    body: UpsertTaxJurisdictionConfigInput,
    stepUpVerified: string
  ): Promise<TaxJurisdictionConfigView> {
    assertValidCountryCode(countryCode);
    return this.request<TaxJurisdictionConfigView>(
      'PUT',
      `/admin/tax/jurisdictions/${encodeURIComponent(countryCode)}`,
      { body, stepUpVerified }
    );
  }

  public adminListTaxAudits(params?: {
    limit?: number;
  }): Promise<{ readonly items: readonly TaxCalculationAuditView[] }> {
    return this.request(
      'GET',
      `/admin/tax/audits${this.buildQuery({ limit: params?.limit })}`
    );
  }

  public quoteStorefrontTax(body: StorefrontTaxQuoteInput): Promise<StorefrontTaxQuoteResponse> {
    assertValidCountryCode(body.destination_country);
    validateCurrencyCode(body.currency);
    return this.request<StorefrontTaxQuoteResponse>('POST', '/storefront/tax/quote', { body });
  }

  public adminListPaymentProviders(): Promise<AdminPaymentProvidersResponse> {
    return this.request<AdminPaymentProvidersResponse>('GET', '/admin/payments/providers');
  }

  public adminUpsertPaymentProvider(
    providerId: string,
    body: UpsertPaymentProviderConfigInput,
    stepUpVerified: string
  ): Promise<PaymentProviderConfigView> {
    return this.request<PaymentProviderConfigView>(
      'PUT',
      `/admin/payments/providers/${encodeURIComponent(providerId)}`,
      { body, stepUpVerified }
    );
  }

  public getStorefrontPaymentCapabilities(params?: {
    country?: string;
    currency?: string;
  }): Promise<StorefrontPaymentCapabilitiesResponse> {
    if (params?.country) assertValidCountryCode(params.country);
    if (params?.currency) validateCurrencyCode(params.currency);
    return this.request<StorefrontPaymentCapabilitiesResponse>(
      'GET',
      `/storefront/payments/capabilities${this.buildQuery({
        country: params?.country,
        currency: params?.currency,
      })}`
    );
  }

  // ---------------------------------------------------------------------------
  // P5-12D Global Privacy & Data Governance + Storefront Privacy Portal
  // ---------------------------------------------------------------------------

  public adminGetPrivacyInventory(): Promise<AdminPrivacyInventoryResponse> {
    return this.request<AdminPrivacyInventoryResponse>('GET', '/admin/privacy/inventory');
  }

  public adminListPrivacyDsars(params?: { limit?: number }): Promise<{ items: PrivacyDsarRecord[] }> {
    return this.request<{ items: PrivacyDsarRecord[] }>(
      'GET',
      `/admin/privacy/dsar${this.buildQuery({ limit: params?.limit })}`
    );
  }

  public adminCreatePrivacyDsar(
    body: AdminCreateDsarInput,
    stepUpVerified: string
  ): Promise<AdminCreateDsarResult> {
    return this.request<AdminCreateDsarResult>('POST', '/admin/privacy/dsar', {
      body,
      stepUpVerified,
    });
  }

  public adminGetPrivacyDsar(dsarId: string): Promise<PrivacyDsarRecord> {
    return this.request<PrivacyDsarRecord>(
      'GET',
      `/admin/privacy/dsar/${encodeURIComponent(dsarId)}`
    );
  }

  public adminVerifyPrivacyDsar(
    dsarId: string,
    body: { challenge_token?: string },
    stepUpVerified: string
  ): Promise<PrivacyDsarRecord> {
    return this.request<PrivacyDsarRecord>(
      'POST',
      `/admin/privacy/dsar/${encodeURIComponent(dsarId)}/verify`,
      { body, stepUpVerified }
    );
  }

  public adminGeneratePrivacyExport(
    dsarId: string,
    body: { format?: 'json' | 'csv'; ttl_seconds?: number },
    stepUpVerified: string
  ): Promise<GeneratedPrivacyExportResponse> {
    return this.request<GeneratedPrivacyExportResponse>(
      'POST',
      `/admin/privacy/dsar/${encodeURIComponent(dsarId)}/export`,
      { body, stepUpVerified }
    );
  }

  public adminRectifyPrivacyDsar(
    dsarId: string,
    body: Record<string, unknown>,
    stepUpVerified: string
  ): Promise<PrivacyDsarRecord> {
    return this.request<PrivacyDsarRecord>(
      'POST',
      `/admin/privacy/dsar/${encodeURIComponent(dsarId)}/rectify`,
      { body, stepUpVerified }
    );
  }

  public adminErasePrivacyDsar(
    dsarId: string,
    stepUpVerified: string
  ): Promise<ErasureExecutionResponse> {
    return this.request<ErasureExecutionResponse>(
      'POST',
      `/admin/privacy/dsar/${encodeURIComponent(dsarId)}/erase`,
      { stepUpVerified }
    );
  }

  public adminReapplyPrivacyTombstones(
    stepUpVerified: string
  ): Promise<{ tombstones_checked: number; rows_rescrubbed: number }> {
    return this.request<{ tombstones_checked: number; rows_rescrubbed: number }>(
      'POST',
      '/admin/privacy/tombstones/reapply',
      { stepUpVerified }
    );
  }

  public adminListPrivacyRetentionPolicies(): Promise<AdminRetentionPoliciesResponse> {
    return this.request<AdminRetentionPoliciesResponse>('GET', '/admin/privacy/retention-policies');
  }

  public adminUpsertPrivacyRetentionPolicy(
    body: UpsertRetentionPolicyPayload,
    stepUpVerified: string
  ): Promise<PrivacyRetentionPolicyRecord> {
    return this.request<PrivacyRetentionPolicyRecord>(
      'PUT',
      '/admin/privacy/retention-policies',
      { body, stepUpVerified }
    );
  }

  public adminEvaluatePrivacyRetention(
    body: Record<string, unknown>
  ): Promise<PrivacyRetentionEvaluationResult> {
    return this.request<PrivacyRetentionEvaluationResult>(
      'POST',
      '/admin/privacy/retention-policies/evaluate',
      { body }
    );
  }

  public adminListPrivacyLegalHolds(): Promise<{ items: PrivacyLegalHoldRecord[] }> {
    return this.request<{ items: PrivacyLegalHoldRecord[] }>('GET', '/admin/privacy/legal-holds');
  }

  public adminCreatePrivacyLegalHold(
    body: CreateLegalHoldPayload,
    stepUpVerified: string
  ): Promise<PrivacyLegalHoldRecord> {
    return this.request<PrivacyLegalHoldRecord>('POST', '/admin/privacy/legal-holds', {
      body,
      stepUpVerified,
    });
  }

  public adminReleasePrivacyLegalHold(
    holdId: string,
    stepUpVerified: string
  ): Promise<PrivacyLegalHoldRecord> {
    return this.request<PrivacyLegalHoldRecord>(
      'POST',
      `/admin/privacy/legal-holds/${encodeURIComponent(holdId)}/release`,
      { stepUpVerified }
    );
  }

  public adminListPrivacyRegions(): Promise<AdminPrivacyRegionsResponse> {
    return this.request<AdminPrivacyRegionsResponse>('GET', '/admin/privacy/regions');
  }

  public adminUpsertPrivacyRegion(
    regionCode: string,
    body: UpsertPrivacyRegionPayload,
    stepUpVerified: string
  ): Promise<PrivacyDataRegionPolicy> {
    return this.request<PrivacyDataRegionPolicy>(
      'PUT',
      `/admin/privacy/regions/${encodeURIComponent(regionCode)}`,
      { body, stepUpVerified }
    );
  }

  public adminListPrivacyAudits(params?: { limit?: number }): Promise<{ items: PrivacyAuditEvent[] }> {
    return this.request<{ items: PrivacyAuditEvent[] }>(
      'GET',
      `/admin/privacy/audits${this.buildQuery({ limit: params?.limit })}`
    );
  }

  public storefrontCreatePrivacyDsar(
    body: { request_type: DsarRequestType; email: string; idempotency_key?: string }
  ): Promise<StorefrontDsarIntakeResponse> {
    return this.request<StorefrontDsarIntakeResponse>('POST', '/storefront/privacy/dsar', { body });
  }

  public storefrontGetPrivacyDsar(
    dsarId: string,
    customerEmail: string
  ): Promise<StorefrontDsarStatusResponse> {
    return this.request<StorefrontDsarStatusResponse>(
      'GET',
      `/storefront/privacy/dsar/${encodeURIComponent(dsarId)}`,
      { headers: { 'X-Ferqora-Customer-Email': customerEmail } }
    );
  }

  public storefrontVerifyPrivacyDsar(
    dsarId: string,
    challengeToken: string
  ): Promise<{ dsar_id: string; status: string; verification_status: string }> {
    return this.request<{ dsar_id: string; status: string; verification_status: string }>(
      'POST',
      `/storefront/privacy/dsar/${encodeURIComponent(dsarId)}/verify`,
      { body: { challenge_token: challengeToken } }
    );
  }

  public storefrontGetPrivacyPreferences(
    customerId: string,
    customerEmail: string
  ): Promise<EffectiveCommunicationPermissions> {
    return this.request<EffectiveCommunicationPermissions>('GET', '/storefront/privacy/preferences', {
      headers: {
        'X-Ferqora-Customer-Id': customerId,
        'X-Ferqora-Customer-Email': customerEmail,
      },
    });
  }

  public storefrontUpdatePrivacyPreferences(
    customerId: string,
    customerEmail: string,
    body: {
      consent_type: string;
      granted: boolean;
      lawful_basis?: string;
      communication_class?: string;
      policy_version?: string;
    }
  ): Promise<EffectiveCommunicationPermissions> {
    return this.request<EffectiveCommunicationPermissions>('PUT', '/storefront/privacy/preferences', {
      body,
      headers: {
        'X-Ferqora-Customer-Id': customerId,
        'X-Ferqora-Customer-Email': customerEmail,
      },
    });
  }

  // =========================================================================
  // P5-12E GLOBAL MERCHANT EXPERIENCE & LOCALIZATION
  // =========================================================================

  public adminGetLocalizationSettings(): Promise<StoreLocalizationSettings> {
    return this.request<StoreLocalizationSettings>('GET', '/admin/localization/settings');
  }

  public adminUpsertLocalizationSettings(
    body: UpsertStoreLocalizationSettingsPayload,
    stepUpProof?: string
  ): Promise<StoreLocalizationSettings> {
    return this.request<StoreLocalizationSettings>('PUT', '/admin/localization/settings', {
      body,
      ...(stepUpProof ? { headers: { 'X-Step-Up-Verified': stepUpProof } } : {}),
    });
  }

  public adminListCatalogTranslations(params?: {
    entity_type?: TranslationEntityType;
    locale?: string;
  }): Promise<AdminCatalogTranslationsResponse> {
    const qs = new URLSearchParams();
    if (params?.entity_type) qs.set('entity_type', params.entity_type);
    if (params?.locale) qs.set('locale', params.locale);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this.request<AdminCatalogTranslationsResponse>('GET', `/admin/localization/translations${suffix}`);
  }

  public adminUpsertCatalogTranslation(
    body: UpsertCatalogTranslationPayload,
    stepUpProof?: string
  ): Promise<CatalogTranslationRecord> {
    return this.request<CatalogTranslationRecord>('PUT', '/admin/localization/translations', {
      body,
      ...(stepUpProof ? { headers: { 'X-Step-Up-Verified': stepUpProof } } : {}),
    });
  }

  public adminApproveCatalogTranslation(
    translationId: string,
    stepUpProof?: string
  ): Promise<CatalogTranslationRecord> {
    return this.request<CatalogTranslationRecord>(
      'POST',
      `/admin/localization/translations/${encodeURIComponent(translationId)}/approve`,
      stepUpProof ? { headers: { 'X-Step-Up-Verified': stepUpProof } } : {}
    );
  }

  public adminPublishCatalogTranslation(
    translationId: string,
    stepUpProof?: string
  ): Promise<CatalogTranslationRecord> {
    return this.request<CatalogTranslationRecord>(
      'POST',
      `/admin/localization/translations/${encodeURIComponent(translationId)}/publish`,
      stepUpProof ? { headers: { 'X-Step-Up-Verified': stepUpProof } } : {}
    );
  }

  public adminExportCatalogTranslations(params?: {
    entity_type?: TranslationEntityType;
    locale?: string;
  }): Promise<CatalogTranslationExportResponse> {
    const qs = new URLSearchParams();
    if (params?.entity_type) qs.set('entity_type', params.entity_type);
    if (params?.locale) qs.set('locale', params.locale);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this.request<CatalogTranslationExportResponse>('GET', `/admin/localization/translations/export${suffix}`);
  }

  public adminImportCatalogTranslations(
    body: { items: readonly UpsertCatalogTranslationPayload[] },
    stepUpProof?: string
  ): Promise<CatalogTranslationImportResponse> {
    return this.request<CatalogTranslationImportResponse>('POST', '/admin/localization/translations/import', {
      body,
      ...(stepUpProof ? { headers: { 'X-Step-Up-Verified': stepUpProof } } : {}),
    });
  }

  public adminUpsertVariantCustomsMetadata(
    variantId: string,
    body: UpsertVariantCustomsMetadataPayload,
    stepUpProof?: string
  ): Promise<VariantCustomsMetadataRecord> {
    return this.request<VariantCustomsMetadataRecord>(
      'PUT',
      `/admin/products/variants/${encodeURIComponent(variantId)}/customs`,
      {
        body,
        ...(stepUpProof ? { headers: { 'X-Step-Up-Verified': stepUpProof } } : {}),
      }
    );
  }

  public storefrontGetLocalization(params?: {
    locale?: string;
    customer_locale?: string;
  }): Promise<StorefrontLocalizationConfig> {
    const qs = new URLSearchParams();
    if (params?.locale) qs.set('locale', params.locale);
    if (params?.customer_locale) qs.set('customer_locale', params.customer_locale);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this.request<StorefrontLocalizationConfig>('GET', `/storefront/localization${suffix}`);
  }

  // =========================================================================
  // P5-12F GLOBAL FX & CURRENCY CONVERSION ENGINE
  // =========================================================================

  public adminListFxProviders(): Promise<AdminFxProvidersResponse> {
    return this.request<AdminFxProvidersResponse>('GET', '/admin/fx/providers');
  }

  public adminUpsertFxProvider(
    providerCode: string,
    body: UpsertFxProviderConfigPayload,
    stepUpProof?: string
  ): Promise<FxProviderConfigRecord> {
    return this.request<FxProviderConfigRecord>(
      'PUT',
      `/admin/fx/providers/${encodeURIComponent(providerCode)}`,
      {
        body,
        ...(stepUpProof ? { headers: { 'X-Step-Up-Verified': stepUpProof } } : {}),
      }
    );
  }

  public adminGetFxPolicy(): Promise<StoreFxPolicyRecord> {
    return this.request<StoreFxPolicyRecord>('GET', '/admin/fx/policy');
  }

  public adminUpsertFxPolicy(
    body: UpsertStoreFxPolicyPayload,
    stepUpProof?: string
  ): Promise<StoreFxPolicyRecord> {
    return this.request<StoreFxPolicyRecord>('PUT', '/admin/fx/policy', {
      body,
      ...(stepUpProof ? { headers: { 'X-Step-Up-Verified': stepUpProof } } : {}),
    });
  }

  public adminListFxRates(): Promise<{ readonly items: readonly FxRateObservationRecord[] }> {
    return this.request<{ readonly items: readonly FxRateObservationRecord[] }>('GET', '/admin/fx/rates');
  }

  public adminRecordFxRate(
    body: RecordFxRateObservationPayload,
    stepUpProof?: string
  ): Promise<FxRateObservationRecord> {
    return this.request<FxRateObservationRecord>('POST', '/admin/fx/rates', {
      body,
      ...(stepUpProof ? { headers: { 'X-Step-Up-Verified': stepUpProof } } : {}),
    });
  }

  public adminRecordFxSettlement(
    body: RecordFxSettlementPayload,
    stepUpProof?: string
  ): Promise<FxSettlementRecord> {
    return this.request<FxSettlementRecord>('POST', '/admin/fx/settlements', {
      body,
      ...(stepUpProof ? { headers: { 'X-Step-Up-Verified': stepUpProof } } : {}),
    });
  }

  public adminListFxAudits(params?: {
    limit?: number;
  }): Promise<{ readonly items: readonly FxAuditEventRecord[] }> {
    const qs = new URLSearchParams();
    if (params?.limit) qs.set('limit', String(params.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this.request<{ readonly items: readonly FxAuditEventRecord[] }>('GET', `/admin/fx/audits${suffix}`);
  }

  public storefrontGetFxCapabilities(): Promise<StorefrontFxCapabilities> {
    return this.request<StorefrontFxCapabilities>('GET', '/storefront/fx/capabilities');
  }

  public storefrontPreviewDisplayFxConversion(body: {
    source_currency: CurrencyCode;
    source_amount_minor: number;
    target_currency: CurrencyCode;
  }): Promise<DisplayFxConversionPreview> {
    return this.request<DisplayFxConversionPreview>('POST', '/storefront/fx/display-preview', { body });
  }

  public storefrontCreateFxQuote(body: CreateTransactionFxQuotePayload): Promise<FxQuoteRecord> {
    return this.request<FxQuoteRecord>('POST', '/storefront/fx/quotes', { body });
  }

  public storefrontGetFxQuote(quoteId: string): Promise<FxQuoteRecord> {
    return this.request<FxQuoteRecord>('GET', `/storefront/fx/quotes/${encodeURIComponent(quoteId)}`);
  }

  public storefrontAcceptFxQuote(quoteId: string): Promise<FxQuoteRecord> {
    return this.request<FxQuoteRecord>(
      'POST',
      `/storefront/fx/quotes/${encodeURIComponent(quoteId)}/accept`
    );
  }

  // =========================================================================
  // P5-12G-03 READ-ONLY GLOBAL MARKET READINESS API (ZERO MUTATION METHODS)
  // =========================================================================

  public adminGetReadinessOverview(params?: {
    readonly release_action?: ReleaseAction;
  }): Promise<AdminReadinessOverviewResponse> {
    return this.request<AdminReadinessOverviewResponse>(
      'GET',
      `/admin/readiness/overview${this.buildQuery({
        release_action: params?.release_action,
      })}`
    );
  }

  public adminGetReadinessCountry(
    countryCode: string,
    params?: AdminReadinessCountryQuery
  ): Promise<AdminReadinessCountryDetailResponse> {
    assertValidCountryCode(countryCode);
    return this.request<AdminReadinessCountryDetailResponse>(
      'GET',
      `/admin/readiness/countries/${encodeURIComponent(countryCode)}${this.buildQuery({
        scope: params?.scope,
        subdivision: params?.subdivision,
        store_id: params?.store_id,
        fulfillment_mode: params?.fulfillment_mode,
        payment_rail_mode: params?.payment_rail_mode,
        product_kind: params?.product_kind,
      })}`
    );
  }

  public adminListReadinessMatrix(
    params?: AdminReadinessMatrixQuery
  ): Promise<AdminReadinessMatrixResponse> {
    if (params?.country_code !== undefined) {
      assertValidCountryCode(params.country_code);
    }
    return this.request<AdminReadinessMatrixResponse>(
      'GET',
      `/admin/readiness/matrix${this.buildQuery({
        scope: params?.scope,
        store_id: params?.store_id,
        country_code: params?.country_code,
        status: params?.status,
        domain_id: params?.domain_id,
        fulfillment_mode: params?.fulfillment_mode,
        payment_rail_mode: params?.payment_rail_mode,
        product_kind: params?.product_kind,
        page: params?.page,
        limit: params?.limit,
      })}`
    );
  }

  public adminListReadinessEvidence(
    params?: AdminReadinessEvidenceQuery
  ): Promise<AdminReadinessEvidenceResponse> {
    if (params?.country_code !== undefined) {
      assertValidCountryCode(params.country_code);
    }
    return this.request<AdminReadinessEvidenceResponse>(
      'GET',
      `/admin/readiness/evidence${this.buildQuery({
        scope: params?.scope,
        domain_id: params?.domain_id,
        country_code: params?.country_code,
        store_id: params?.store_id,
        status: params?.status,
        evidence_kind: params?.evidence_kind,
        classification: params?.classification,
        page: params?.page,
        limit: params?.limit,
      })}`
    );
  }

  public adminListReadinessApprovals(
    params?: AdminReadinessApprovalsQuery
  ): Promise<AdminReadinessApprovalsResponse> {
    if (params?.country_code !== undefined) {
      assertValidCountryCode(params.country_code);
    }
    return this.request<AdminReadinessApprovalsResponse>(
      'GET',
      `/admin/readiness/approvals${this.buildQuery({
        decision_id: params?.decision_id,
        auth_id: params?.auth_id,
        country_code: params?.country_code,
        status: params?.status,
        scope_code: params?.scope_code,
        page: params?.page,
        limit: params?.limit,
      })}`
    );
  }

  public adminListReadinessAudits(
    params?: AdminReadinessAuditsQuery
  ): Promise<AdminReadinessAuditsResponse> {
    if (params?.country_code !== undefined) {
      assertValidCountryCode(params.country_code);
    }
    return this.request<AdminReadinessAuditsResponse>(
      'GET',
      `/admin/readiness/audits${this.buildQuery({
        event_kind: params?.event_kind,
        scope: params?.scope,
        country_code: params?.country_code,
        store_id: params?.store_id,
        from: params?.from,
        to: params?.to,
        page: params?.page,
        limit: params?.limit,
      })}`
    );
  }
}

// =============================================================================
// P5-12C GLOBAL TAX & PAYMENT PROVIDER TYPES
// =============================================================================

export type TaxJurisdictionStatus =
  | 'not_configured'
  | 'pending_review'
  | 'test_only'
  | 'approved_for_activation'
  | 'active'
  | 'blocked';

export type TaxProviderLifecycleState =
  | 'unconfigured'
  | 'test_only'
  | 'pending_review'
  | 'approved'
  | 'active'
  | 'suspended';

export type PaymentProviderLifecycleState =
  | 'unconfigured'
  | 'test_only'
  | 'pending_review'
  | 'approved'
  | 'active'
  | 'suspended';

export interface TaxJurisdictionConfigView {
  readonly id: string;
  readonly store_id: string;
  readonly country_code: string;
  readonly region_code: string;
  readonly status: TaxJurisdictionStatus;
  readonly tax_regime: string;
  readonly provider_id: string;
  readonly rule_version: number;
  readonly tax_inclusive: boolean;
  readonly supports_b2b_reverse_charge: boolean;
  readonly owner_authorization_ref?: string | null;
  readonly specialist_clearance_ref?: string | null;
  readonly notes?: string | null;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface UpsertTaxJurisdictionConfigInput {
  readonly region_code?: string | null;
  readonly status: TaxJurisdictionStatus;
  readonly tax_regime: string;
  readonly provider_id?: string | null;
  readonly tax_inclusive?: boolean;
  readonly supports_b2b_reverse_charge?: boolean;
  readonly owner_authorization_ref?: string | null;
  readonly specialist_clearance_ref?: string | null;
  readonly notes?: string | null;
}

export interface TaxProviderConfigView {
  readonly id: string;
  readonly store_id: string;
  readonly provider_id: string;
  readonly display_name: string;
  readonly lifecycle_state: TaxProviderLifecycleState;
  readonly capability_version: string;
  readonly supported_countries: readonly string[];
  readonly supported_currencies: readonly string[];
  readonly supported_tax_regimes: readonly string[];
  readonly timeout_ms: number;
  readonly max_retries: number;
  readonly fail_closed_on_outage: boolean;
  readonly has_credentials: boolean;
  readonly health_status: string;
  readonly updated_at: string;
}

export interface UpsertTaxProviderConfigInput {
  readonly display_name: string;
  readonly lifecycle_state: TaxProviderLifecycleState;
  readonly capability_version?: string;
  readonly supported_countries?: readonly string[];
  readonly supported_currencies?: readonly string[];
  readonly supported_tax_regimes?: readonly string[];
  readonly timeout_ms?: number;
  readonly max_retries?: number;
  readonly fail_closed_on_outage?: boolean;
  readonly credentials_secret?: string;
  readonly health_status?: string;
  readonly owner_authorization_ref?: string | null;
  readonly specialist_clearance_ref?: string | null;
}

export interface TaxCalculationAuditView {
  readonly id: string;
  readonly store_id: string;
  readonly calculation_ref: string;
  readonly event_kind: string;
  readonly provider_id: string;
  readonly rule_version: number;
  readonly destination_country: string;
  readonly destination_region?: string | null;
  readonly currency_code: string;
  readonly applicability_outcome: string;
  readonly taxable_base_minor: number;
  readonly tax_total_minor: number;
  readonly rounding_mode: string;
  readonly order_id?: string | null;
  readonly checkout_session_id?: string | null;
  readonly failure_code?: string | null;
  readonly request_id: string;
  readonly created_at: string;
}

export interface StorefrontTaxQuoteInput {
  readonly currency: string;
  readonly destination_country: string;
  readonly destination_region?: string | null;
  readonly destination_postal_code?: string | null;
  readonly shipping_amount_minor?: number | null;
  readonly b2b_eligible?: boolean;
  readonly tax_id_provided?: boolean;
  readonly tax_id_validated?: boolean;
  readonly reverse_charge_requested?: boolean;
  readonly lines: readonly {
    readonly line_key: string;
    readonly product_classification?: string;
    readonly tax_class?: string;
    readonly amount_minor: number;
    readonly quantity?: number;
  }[];
}

export interface StorefrontTaxQuoteResponse {
  readonly is_estimate: boolean;
  readonly jurisdiction_status: TaxJurisdictionStatus;
  readonly tax_regime: string;
  readonly quote: {
    readonly provider_id: string;
    readonly capability_version: string;
    readonly rule_version: number;
    readonly calculation_ref: string;
    readonly currency: string;
    readonly tax_inclusive: boolean;
    readonly applicability_outcome: string;
    readonly taxable_base_total: Money;
    readonly tax_total: Money;
    readonly gross_total: Money;
    readonly decision_reason: string;
  };
}

export interface PaymentProviderDescriptor {
  readonly provider_id: string;
  readonly display_name: string;
  readonly capability_version: string;
  readonly default_lifecycle_state: PaymentProviderLifecycleState;
  readonly supported_countries: readonly string[];
  readonly account_country_restrictions: readonly string[];
  readonly supported_presentment_currencies: readonly string[];
  readonly supports_all_active_iso_currencies: boolean;
  readonly supported_payment_methods: readonly string[];
  readonly supported_capture_methods: readonly string[];
  readonly supports_refunds: boolean;
  readonly supports_partial_refunds: boolean;
  readonly supports_disputes: boolean;
  readonly supports_recurring: boolean;
  readonly wire_encoding_note: string;
  readonly catalog_scope_note: string;
}

export interface PaymentProviderConfigView {
  readonly id: string;
  readonly store_id: string;
  readonly provider_id: string;
  readonly lifecycle_state: PaymentProviderLifecycleState;
  readonly account_reference?: string | null;
  readonly account_country_code?: string | null;
  readonly settlement_currency?: string | null;
  readonly enabled_payment_methods: readonly string[];
  readonly allowed_countries: readonly string[];
  readonly capture_method: string;
  readonly capability_version: string;
  readonly health_status: string;
  readonly has_credentials: boolean;
  readonly owner_authorization_ref?: string | null;
  readonly external_verification_ref?: string | null;
  readonly test_evidence_ref?: string | null;
  readonly updated_at: string;
}

export interface UpsertPaymentProviderConfigInput {
  readonly lifecycle_state: PaymentProviderLifecycleState;
  readonly account_reference?: string | null;
  readonly account_country_code?: string | null;
  readonly settlement_currency?: string | null;
  readonly enabled_payment_methods: readonly string[];
  readonly allowed_countries: readonly string[];
  readonly capture_method?: string;
  readonly health_status?: string;
  readonly credentials_secret?: string;
  readonly owner_authorization_ref?: string | null;
  readonly external_verification_ref?: string | null;
  readonly test_evidence_ref?: string | null;
}

export interface AdminPaymentProvidersResponse {
  readonly capability_version: string;
  readonly production_providers_active: number;
  readonly descriptors: readonly PaymentProviderDescriptor[];
  readonly configured_providers: readonly PaymentProviderConfigView[];
}

export interface StorefrontPaymentCapabilityEntry {
  readonly provider_id: string;
  readonly display_name: string;
  readonly capability_version: string;
  readonly lifecycle_state: string;
  readonly eligible_for_filter: boolean;
  readonly ineligibility_reason?: string | null;
  readonly supported_payment_methods: readonly string[];
  readonly supported_capture_methods: readonly string[];
  readonly supports_all_active_iso_currencies: boolean;
  readonly supported_presentment_currencies_count: number;
  readonly settlement_currency?: string | null;
  readonly wire_encoding_note: string;
  readonly catalog_scope_note: string;
}

export interface StorefrontPaymentCapabilitiesResponse {
  readonly capability_version: string;
  readonly filter_country?: string | null;
  readonly filter_currency?: string | null;
  readonly providers: readonly StorefrontPaymentCapabilityEntry[];
}

// =============================================================================
// P5-12D GLOBAL PRIVACY & DATA GOVERNANCE TYPES
// =============================================================================

export type DsarRequestType =
  | 'access'
  | 'export'
  | 'rectification'
  | 'erasure'
  | 'restriction'
  | 'objection';

export type DsarStatus =
  | 'received'
  | 'identity_verification_required'
  | 'verified'
  | 'in_progress'
  | 'partially_completed'
  | 'blocked_legal_hold'
  | 'rejected'
  | 'completed'
  | 'closed';

export type DataTransferStatus =
  | 'not_assessed'
  | 'pending_review'
  | 'conditional'
  | 'approved'
  | 'blocked';

export interface PrivacyFieldClassificationEntry {
  readonly table_name: string;
  readonly fields: readonly string[];
  readonly category: string;
  readonly subject_type: string;
  readonly tenant_ownership: string;
  readonly processing_purpose: string;
  readonly data_source: string;
  readonly encrypted_at_rest: boolean;
  readonly logged_or_replicated: string;
  readonly retention_policy_ref: string;
  readonly region_classification: string;
  readonly export_eligible: boolean;
  readonly deletion_policy: string;
  readonly legal_hold_capable: boolean;
  readonly implemented_in_schema_v15: boolean;
}

export interface AdminPrivacyInventoryResponse {
  readonly policy_version: string;
  readonly schema_version: number;
  readonly responsibility_boundary_note: string;
  readonly active_data_residency_regions: number;
  readonly countries_marked_supported: number;
  readonly entries: readonly PrivacyFieldClassificationEntry[];
}

export interface PrivacyDsarRecord {
  readonly id: string;
  readonly store_id: string;
  readonly request_type: DsarRequestType;
  readonly status: DsarStatus;
  readonly subject_type: string;
  readonly subject_customer_id?: string | null;
  readonly subject_email_sha256: string;
  readonly requester_channel: string;
  readonly verification_method: string;
  readonly verification_status: string;
  readonly verified_at?: string | null;
  readonly idempotency_key: string;
  readonly correlation_id: string;
  readonly policy_version: string;
  readonly per_system_status_json: Record<string, unknown>;
  readonly external_dependencies_json: readonly Record<string, unknown>[];
  readonly resolution_summary?: string | null;
  readonly reason_code?: string | null;
  readonly created_at: string;
  readonly updated_at: string;
  readonly completed_at?: string | null;
}

export interface AdminCreateDsarInput {
  readonly request_type: DsarRequestType;
  readonly subject_type?: string;
  readonly subject_email: string;
  readonly subject_customer_id?: string;
  readonly pre_verified?: boolean;
  readonly idempotency_key?: string;
}

export interface AdminCreateDsarResult {
  readonly dsar: PrivacyDsarRecord;
  readonly replayed: boolean;
  readonly verification_challenge_token?: string;
}

export interface GeneratedPrivacyExportResponse {
  readonly artifact: {
    readonly id: string;
    readonly format: 'json' | 'csv';
    readonly status: string;
    readonly payload_sha256: string;
    readonly byte_size: number;
    readonly expires_at: string;
    readonly manifest_json: Record<string, unknown>;
  };
  readonly download_token: string;
  readonly dsar: PrivacyDsarRecord;
}

export interface ErasureExecutionResponse {
  readonly dsar: PrivacyDsarRecord;
  readonly tombstone_id: string;
  readonly scrubbed_tables: readonly string[];
  readonly retained_financial_orders_count: number;
  readonly external_dependencies: readonly Record<string, unknown>[];
  readonly external_dsar_actions_executed: number;
}

export interface PrivacyRetentionPolicyRecord {
  readonly id: string;
  readonly store_id?: string | null;
  readonly data_category: string;
  readonly record_type: string;
  readonly purpose: string;
  readonly ownership: string;
  readonly policy_reference: string;
  readonly start_event: string;
  readonly retention_days?: number | null;
  readonly action: string;
  readonly active: boolean;
  readonly policy_version: number;
  readonly effective_from?: string | null;
  readonly effective_until?: string | null;
}

export interface AdminRetentionPoliciesResponse {
  readonly default_destructive_policies_seeded: number;
  readonly unknown_policy_behavior: string;
  readonly policies: readonly PrivacyRetentionPolicyRecord[];
}

export interface UpsertRetentionPolicyPayload {
  readonly platform_wide?: boolean;
  readonly data_category: string;
  readonly record_type: string;
  readonly purpose: string;
  readonly ownership?: string;
  readonly policy_reference: string;
  readonly start_event: string;
  readonly retention_days?: number | null;
  readonly action: string;
  readonly active?: boolean;
  readonly effective_from?: string | null;
  readonly effective_until?: string | null;
}

export interface PrivacyRetentionEvaluationResult {
  readonly outcome: string;
  readonly reason_code: string;
  readonly matched_policy_id?: string | null;
  readonly matched_policy_version?: number | null;
  readonly recommended_action?: string | null;
  readonly eligible_at?: string | null;
}

export interface PrivacyLegalHoldRecord {
  readonly id: string;
  readonly store_id: string;
  readonly subject_customer_id?: string | null;
  readonly order_id?: string | null;
  readonly scope_type: string;
  readonly reason_code: string;
  readonly authority_reference: string;
  readonly status: string;
  readonly placed_at: string;
  readonly released_at?: string | null;
  readonly notes?: string | null;
}

export interface CreateLegalHoldPayload {
  readonly scope_type: 'customer' | 'order' | 'store';
  readonly subject_customer_id?: string;
  readonly order_id?: string;
  readonly reason_code: string;
  readonly authority_reference: string;
  readonly notes?: string;
}

export interface PrivacyDataRegionPolicy {
  readonly id: string;
  readonly store_id?: string | null;
  readonly region_code: string;
  readonly country_code?: string | null;
  readonly data_location: string;
  readonly processing_location: string;
  readonly residency_constraint: string;
  readonly transfer_status: DataTransferStatus;
  readonly subprocessor_category?: string | null;
  readonly legal_basis_ref?: string | null;
  readonly owner_authorization_ref?: string | null;
  readonly specialist_clearance_ref?: string | null;
  readonly policy_version: number;
}

export interface AdminPrivacyRegionsResponse {
  readonly active_data_residency_regions: number;
  readonly items: readonly PrivacyDataRegionPolicy[];
}

export interface UpsertPrivacyRegionPayload {
  readonly platform_wide?: boolean;
  readonly country_code?: string;
  readonly data_location: string;
  readonly processing_location: string;
  readonly residency_constraint?: string;
  readonly transfer_status: DataTransferStatus;
  readonly subprocessor_category?: string;
  readonly legal_basis_ref?: string;
  readonly owner_authorization_ref?: string;
  readonly specialist_clearance_ref?: string;
}

export interface PrivacyAuditEvent {
  readonly id: string;
  readonly store_id?: string | null;
  readonly dsar_request_id?: string | null;
  readonly event_kind: string;
  readonly actor_type: string;
  readonly actor_id?: string | null;
  readonly target_type: string;
  readonly target_id?: string | null;
  readonly outcome: string;
  readonly reason_code?: string | null;
  readonly policy_version?: string | null;
  readonly correlation_id: string;
  readonly metadata_json: Record<string, unknown>;
  readonly occurred_at: string;
}

export interface StorefrontDsarIntakeResponse {
  readonly dsar_id: string;
  readonly request_type: DsarRequestType;
  readonly status: DsarStatus;
  readonly verification_required: boolean;
  readonly replayed: boolean;
  readonly message: string;
  readonly verification_challenge_token?: string;
}

export interface StorefrontDsarStatusResponse {
  readonly dsar_id: string;
  readonly request_type: DsarRequestType;
  readonly status: DsarStatus;
  readonly verification_status: string;
  readonly reason_code?: string | null;
  readonly resolution_summary?: string | null;
  readonly external_dependencies: readonly Record<string, unknown>[];
  readonly created_at: string;
  readonly updated_at: string;
  readonly completed_at?: string | null;
}

export interface EffectiveCommunicationPermissions {
  readonly customer_id: string;
  readonly required_service_comm_allowed: boolean;
  readonly optional_marketing_allowed: boolean;
  readonly analytics_cookies_allowed: boolean;
  readonly history: readonly Record<string, unknown>[];
}

// =============================================================================
// P5-12E GLOBAL MERCHANT EXPERIENCE & LOCALIZATION TYPES
// =============================================================================

export type TranslationEntityType = 'product' | 'variant' | 'category' | 'collection' | 'page' | 'shipping_method';

export type TranslationStatus = 'not_translated' | 'draft' | 'needs_review' | 'approved' | 'published';

export type TextDirection = 'ltr' | 'rtl';

export interface StoreLocalizationSettings {
  readonly store_id: string;
  readonly default_locale: string;
  readonly fallback_locale: string;
  readonly enabled_locales: readonly string[];
  readonly show_language_switcher: boolean;
  readonly default_timezone: string;
  readonly currency_display_mode: string;
  readonly updated_at: string;
}

export interface UpsertStoreLocalizationSettingsPayload {
  readonly default_locale: string;
  readonly fallback_locale: string;
  readonly enabled_locales: readonly string[];
  readonly show_language_switcher: boolean;
  readonly default_timezone: string;
  readonly currency_display_mode?: string | null;
}

export interface CatalogTranslationRecord {
  readonly id: string;
  readonly store_id: string;
  readonly entity_type: TranslationEntityType;
  readonly entity_id: string;
  readonly locale_code: string;
  readonly title?: string | null;
  readonly description_sanitized_html?: string | null;
  readonly slug?: string | null;
  readonly seo_title?: string | null;
  readonly seo_description?: string | null;
  readonly alt_text?: string | null;
  readonly content_json: Record<string, unknown>;
  readonly status: TranslationStatus;
  readonly is_machine_generated: boolean;
  readonly approved_by_user_id?: string | null;
  readonly approved_at?: string | null;
  readonly published_at?: string | null;
  readonly version: number;
  readonly updated_at: string;
}

export interface UpsertCatalogTranslationPayload {
  readonly entity_type: TranslationEntityType;
  readonly entity_id: string;
  readonly locale_code: string;
  readonly title?: string | null;
  readonly description_html?: string | null;
  readonly slug?: string | null;
  readonly seo_title?: string | null;
  readonly seo_description?: string | null;
  readonly alt_text?: string | null;
  readonly content_json?: Record<string, unknown>;
  readonly status?: TranslationStatus;
  readonly is_machine_generated?: boolean;
}

export interface AdminCatalogTranslationsResponse {
  readonly items: readonly CatalogTranslationRecord[];
  readonly completeness: {
    readonly total: number;
    readonly published: number;
    readonly approved: number;
    readonly needs_review: number;
    readonly draft: number;
    readonly not_translated: number;
  };
}

export interface CatalogTranslationExportResponse {
  readonly exported_at: string;
  readonly count: number;
  readonly items: readonly CatalogTranslationRecord[];
}

export interface CatalogTranslationImportResponse {
  readonly imported_count: number;
  readonly items: readonly CatalogTranslationRecord[];
}

export interface VariantCustomsMetadataRecord {
  readonly variant_id: string;
  readonly sku: string;
  readonly country_of_origin?: string | null;
  readonly customs_description?: string | null;
  readonly hs_tariff_code?: string | null;
  readonly declared_value_minor?: number | null;
  readonly declared_value_currency?: string | null;
  readonly weight_grams?: number | null;
  readonly length_mm?: number | null;
  readonly width_mm?: number | null;
  readonly height_mm?: number | null;
  readonly legal_disclaimer: string;
}

export interface UpsertVariantCustomsMetadataPayload {
  readonly country_of_origin?: string | null;
  readonly customs_description?: string | null;
  readonly hs_tariff_code?: string | null;
  readonly declared_value_minor?: number | null;
  readonly declared_value_currency?: string | null;
}

export interface StorefrontLocalizationConfig {
  readonly resolved_locale: string;
  readonly direction: TextDirection;
  readonly resolution_source: string;
  readonly fallback_chain: readonly string[];
  readonly browser_suggested_locale?: string | null;
  readonly default_locale: string;
  readonly fallback_locale: string;
  readonly enabled_locales: readonly string[];
  readonly show_language_switcher: boolean;
  readonly default_timezone: string;
  readonly currency_display_mode: string;
  readonly locale_independence_note: string;
}

// =============================================================================
// P5-12F GLOBAL FX & CURRENCY CONVERSION ENGINE TYPES & ZERO-FLOAT HELPERS
// =============================================================================

export type FxRateType = 'reference_rate' | 'indicative_rate' | 'executable_rate';

export type FxQuoteStatus =
  | 'created'
  | 'validated'
  | 'accepted'
  | 'expired'
  | 'rejected'
  | 'consumed'
  | 'cancelled'
  | 'superseded';

export type FxFeeRecipient = 'none' | 'merchant' | 'platform' | 'provider';

export type FxProviderHealthStatus = 'healthy' | 'degraded' | 'unavailable';

export type FxRoundingMode = 'half_even' | 'half_up' | 'floor' | 'ceil';
export type RoundingMode = FxRoundingMode;

export interface FxProviderConfigRecord {
  readonly id: string;
  readonly store_id?: string | null;
  readonly provider_code: string;
  readonly display_name: string;
  readonly rate_type: FxRateType;
  readonly lifecycle_state: PaymentProviderLifecycleState;
  readonly health_status: FxProviderHealthStatus;
  readonly supported_pairs: readonly string[];
  readonly reference_freshness_ttl_seconds: number;
  readonly executable_quote_ttl_seconds: number;
  readonly is_synthetic_test_only: boolean;
  readonly owner_authorization_ref?: string | null;
  readonly external_verification_ref?: string | null;
  readonly test_evidence_ref?: string | null;
  readonly version: number;
  readonly updated_at: string;
}

export interface AdminFxProvidersResponse {
  readonly production_fx_providers_active: number;
  readonly real_fx_api_calls: number;
  readonly real_fx_conversions_executed: number;
  readonly items: readonly FxProviderConfigRecord[];
}

export interface UpsertFxProviderConfigPayload {
  readonly display_name: string;
  readonly rate_type: FxRateType;
  readonly lifecycle_state: PaymentProviderLifecycleState;
  readonly health_status?: FxProviderHealthStatus;
  readonly supported_pairs?: readonly string[];
  readonly reference_freshness_ttl_seconds?: number;
  readonly executable_quote_ttl_seconds?: number;
  readonly is_synthetic_test_only?: boolean;
  readonly owner_authorization_ref?: string;
  readonly external_verification_ref?: string;
  readonly test_evidence_ref?: string;
}

export interface StoreFxPolicyRecord {
  readonly store_id: string;
  readonly base_currency: CurrencyCode;
  readonly allowed_display_currencies: readonly string[];
  readonly allowed_transaction_currencies: readonly string[];
  readonly display_conversion_enabled: boolean;
  readonly transaction_conversion_enabled: boolean;
  readonly triangulation_enabled: boolean;
  readonly triangulation_pivot_currency?: string | null;
  readonly rounding_mode: RoundingMode;
  readonly spread_bps: number;
  readonly fixed_fee_minor: number;
  readonly fixed_fee_currency?: string | null;
  readonly proportional_fee_bps: number;
  readonly fee_recipient: FxFeeRecipient;
  readonly policy_version: number;
  readonly updated_at: string;
}

export interface UpsertStoreFxPolicyPayload {
  readonly base_currency: CurrencyCode;
  readonly allowed_display_currencies?: readonly string[];
  readonly allowed_transaction_currencies?: readonly string[];
  readonly display_conversion_enabled?: boolean;
  readonly transaction_conversion_enabled?: boolean;
  readonly triangulation_enabled?: boolean;
  readonly triangulation_pivot_currency?: string | null;
  readonly rounding_mode?: RoundingMode;
  readonly spread_bps?: number;
  readonly fixed_fee_minor?: number;
  readonly fixed_fee_currency?: string | null;
  readonly proportional_fee_bps?: number;
  readonly fee_recipient?: FxFeeRecipient;
}

export interface FxRateObservationRecord {
  readonly id: string;
  readonly store_id?: string | null;
  readonly provider_code: string;
  readonly base_currency: CurrencyCode;
  readonly quote_currency: CurrencyCode;
  readonly scaled_rate: number;
  readonly rate_scale: number;
  readonly rate_decimal_str: string;
  readonly rate_type: FxRateType;
  readonly source_version: string;
  readonly provenance_tag: string;
  readonly is_synthetic_test_only: boolean;
  readonly quoted_at: string;
  readonly effective_from: string;
  readonly expires_at: string;
}

export interface RecordFxRateObservationPayload {
  readonly provider_code: string;
  readonly base_currency: CurrencyCode;
  readonly quote_currency: CurrencyCode;
  readonly rate_decimal_str: string;
  readonly rate_type: FxRateType;
  readonly source_version: string;
  readonly provenance_tag?: string;
  readonly is_synthetic_test_only?: boolean;
  readonly ttl_seconds?: number;
  readonly quoted_at_offset_seconds?: number;
}

export interface FxConversionLegRecord {
  readonly leg_index: number;
  readonly base_currency: CurrencyCode;
  readonly quote_currency: CurrencyCode;
  readonly rate_decimal_str: string;
  readonly scaled_rate: number;
  readonly rate_scale: number;
  readonly provider_code: string;
  readonly source_version: string;
  readonly rate_timestamp: string;
}

export interface DisplayFxConversionPreview {
  readonly base_currency: CurrencyCode;
  readonly display_currency: CurrencyCode;
  readonly source_amount: Money;
  readonly display_converted_amount: Money;
  readonly base_rate_str: string;
  readonly effective_rate_str: string;
  readonly rate_type: FxRateType;
  readonly provider_code: string;
  readonly source_version: string;
  readonly provenance_tag: string;
  readonly is_synthetic_test_only: boolean;
  readonly rate_timestamp: string;
  readonly spread_bps: number;
  readonly spread_amount: Money;
  readonly total_fee_amount: Money;
  readonly legs: readonly FxConversionLegRecord[];
  readonly is_indicative_only: boolean;
  readonly guaranteed_payable: boolean;
  readonly cart_or_order_mutated: boolean;
  readonly disclosure_notice: string;
}

export interface CreateTransactionFxQuotePayload {
  readonly base_currency: CurrencyCode;
  readonly quote_currency: CurrencyCode;
  readonly source_amount_minor: number;
  readonly destination_country?: string | null;
  readonly payment_provider?: string | null;
}

export interface FxSnapshotRecord {
  readonly quote_id: string;
  readonly base_currency: CurrencyCode;
  readonly quote_currency: CurrencyCode;
  readonly source_amount: Money;
  readonly base_converted_amount: Money;
  readonly spread_bps: number;
  readonly spread_amount: Money;
  readonly fixed_fee_amount: Money;
  readonly proportional_fee_bps: number;
  readonly proportional_fee_amount: Money;
  readonly total_fee_amount: Money;
  readonly fee_recipient: FxFeeRecipient;
  readonly final_converted_amount: Money;
  readonly base_rate_str: string;
  readonly effective_rate_str: string;
  readonly rate_type: FxRateType;
  readonly provider_code: string;
  readonly source_version: string;
  readonly provenance_tag: string;
  readonly is_synthetic_test_only: boolean;
  readonly rounding_mode: RoundingMode;
  readonly policy_version: number;
  readonly rate_timestamp: string;
  readonly quote_created_at: string;
  readonly quote_expires_at: string;
  readonly accepted_at?: string | null;
  readonly legs: readonly FxConversionLegRecord[];
  readonly snapshot_hash: string;
}

export interface FxQuoteRecord {
  readonly id: string;
  readonly store_id: string;
  readonly status: FxQuoteStatus;
  readonly snapshot: FxSnapshotRecord;
  readonly superseded_by_quote_id?: string | null;
}

export interface RecordFxSettlementPayload {
  readonly order_id: string;
  readonly payment_intent_id?: string | null;
  readonly refund_id?: string | null;
  readonly record_kind?: 'payment_settlement' | 'refund_settlement';
  readonly presentment_currency: CurrencyCode;
  readonly presentment_amount_minor: number;
  readonly settlement_currency: CurrencyCode;
  readonly settlement_amount_minor?: number | null;
  readonly provider_reported_rate_str?: string | null;
  readonly provider_fee_minor?: number | null;
  readonly provider_fee_currency?: CurrencyCode | null;
  readonly provider_code: string;
  readonly provider_settlement_ref?: string | null;
  readonly evidence_source: 'pending_provider_report' | 'authorized_provider_webhook' | 'synthetic_test_fixture';
}

export interface FxSettlementRecord {
  readonly id: string;
  readonly store_id: string;
  readonly order_id: string;
  readonly payment_intent_id?: string | null;
  readonly refund_id?: string | null;
  readonly record_kind: string;
  readonly presentment_amount: Money;
  readonly settlement_currency: CurrencyCode;
  readonly settlement_amount?: Money | null;
  readonly provider_reported_rate_str?: string | null;
  readonly provider_fee?: Money | null;
  readonly provider_code: string;
  readonly provider_settlement_ref?: string | null;
  readonly evidence_source: string;
  readonly created_at: string;
}

export interface FxAuditEventRecord {
  readonly id: string;
  readonly store_id?: string | null;
  readonly quote_id?: string | null;
  readonly order_id?: string | null;
  readonly event_kind: string;
  readonly actor_type: string;
  readonly outcome: string;
  readonly reason_code?: string | null;
  readonly base_currency?: string | null;
  readonly quote_currency?: string | null;
  readonly policy_version?: number | null;
  readonly correlation_id: string;
  readonly metadata_json: Record<string, unknown>;
  readonly occurred_at: string;
}

export interface StorefrontFxCapabilities {
  readonly base_currency: CurrencyCode;
  readonly allowed_display_currencies: readonly string[];
  readonly allowed_transaction_currencies: readonly string[];
  readonly display_conversion_enabled: boolean;
  readonly transaction_conversion_enabled: boolean;
  readonly rounding_mode: RoundingMode;
  readonly spread_bps: number;
  readonly fixed_fee_minor: number;
  readonly fixed_fee_currency?: string | null;
  readonly proportional_fee_bps: number;
  readonly fee_recipient: FxFeeRecipient;
  readonly policy_version: number;
  readonly locale_switch_never_converts_currency: boolean;
  readonly display_conversion_is_indicative_only: boolean;
}

function divideAndRoundBigIntToMoney(
  numerator: bigint,
  denominator: bigint,
  currency: CurrencyCode,
  mode: RoundingMode
): Money {
  if (denominator <= 0n) {
    throw new RangeError('Division denominator must be strictly positive');
  }
  const quotient = numerator / denominator;
  const remainder = numerator % denominator;
  let rounded = quotient;
  if (remainder !== 0n) {
    switch (mode) {
      case 'floor':
        rounded = quotient;
        break;
      case 'ceil':
        rounded = quotient + 1n;
        break;
      case 'half_up': {
        const doubled = remainder * 2n;
        rounded = doubled >= denominator ? quotient + 1n : quotient;
        break;
      }
      case 'half_even': {
        const doubled = remainder * 2n;
        if (doubled > denominator) {
          rounded = quotient + 1n;
        } else if (doubled < denominator) {
          rounded = quotient;
        } else {
          rounded = quotient % 2n === 0n ? quotient : quotient + 1n;
        }
        break;
      }
    }
  }
  if (rounded > BigInt(Number.MAX_SAFE_INTEGER) || rounded < 0n) {
    throw new MonetaryValidationError(
      'ARITHMETIC_OVERFLOW',
      `Converted monetary amount exceeds safe integer bounds for ${currency}`
    );
  }
  return { amount_minor: Number(rounded), currency };
}

/**
 * Converts `source` (`Money`) to `targetCurrency` using an exact decimal rate string (e.g. `"0.925"`, `"149.85"`)
 * with 100% BigInt integer arithmetic and ZERO JavaScript floating-point math.
 */
export function convertMoneyWithExactRate(
  source: Money,
  targetCurrency: CurrencyCode,
  rateDecimalStr: string,
  mode: RoundingMode = 'half_even'
): Money {
  assertValidMoney(source);
  if (!isActiveCommerceCurrency(source.currency)) {
    throw new TypeError(`Unsupported base currency: ${source.currency}`);
  }
  if (!isActiveCommerceCurrency(targetCurrency)) {
    throw new TypeError(`Unsupported target currency: ${targetCurrency}`);
  }
  if (source.currency === targetCurrency) {
    throw new TypeError(`FX pair requires distinct base and quote currencies (${source.currency})`);
  }
  if (!/^\d+(\.\d{1,12})?$/.test(rateDecimalStr)) {
    throw new TypeError(`Invalid FX decimal rate string: '${rateDecimalStr}'`);
  }
  const parts = rateDecimalStr.split('.');
  const wholeStr = parts[0] ?? '0';
  const fracStr = parts[1] ?? '';
  const scale = BigInt(fracStr.length);
  const scaledRate = BigInt(wholeStr) * 10n ** scale + (fracStr ? BigInt(fracStr) : 0n);
  if (scaledRate <= 0n) {
    throw new RangeError('FX rate must be strictly positive');
  }
  const srcExp = BigInt(getCurrencyMinorUnits(source.currency));
  const dstExp = BigInt(getCurrencyMinorUnits(targetCurrency));
  const numerator = BigInt(source.amount_minor) * scaledRate * 10n ** dstExp;
  const denominator = 10n ** (srcExp + scale);
  return divideAndRoundBigIntToMoney(numerator, denominator, targetCurrency, mode);
}


// =============================================================================
// P5-12G-03 READ-ONLY GLOBAL MARKET READINESS TYPES (ZERO Record<string, unknown>)
// =============================================================================

export type ReadinessStatus =
  | 'READY'
  | 'CONDITIONAL'
  | 'BLOCKED'
  | 'PENDING_REVIEW'
  | 'UNKNOWN'
  | 'EXPIRED'
  | 'NOT_APPLICABLE';

export type ReadinessScopeKind =
  | 'platform_country'
  | 'store_market'
  | 'platform_release_governance';

export type ReadinessDomain =
  | 'legal_and_regulatory_review'
  | 'country_registry_and_sanctions'
  | 'payment_rails_and_providers'
  | 'tax_invoicing_and_reporting'
  | 'shipping_and_fulfillment'
  | 'currency_settlement_and_fx'
  | 'privacy_and_cross_border_data'
  | 'language_locale_and_timezone'
  | 'support_refund_dispute_ops'
  | 'security_and_operational_readiness'
  | 'independent_release_and_governance';

export type ReadinessDomainId =
  | 'domain_01_legal_regulatory'
  | 'domain_02_country_sanctions'
  | 'domain_03_payment_rails'
  | 'domain_04_tax_invoicing'
  | 'domain_05_shipping_fulfillment'
  | 'domain_06_currency_fx'
  | 'domain_07_privacy_data'
  | 'domain_08_language_locale'
  | 'domain_09_support_disputes'
  | 'domain_10_security_operations'
  | 'domain_11_release_governance';

export type ReleaseAction =
  | 'remote_ci'
  | 'oidc_signing'
  | 'rekor_disclosure'
  | 'github_release'
  | 'oci_publication'
  | 'public_beta';

export type ReadinessFulfillmentMode = 'physical' | 'mixed' | 'digital_only';

export type ReadinessPaymentRailMode = 'online_card_or_apm' | 'manual_offline_only';

export type ReadinessBlockerClass =
  | 'platform_hard_block'
  | 'missing_evidence'
  | 'expired_evidence'
  | 'revoked_evidence'
  | 'rejected_or_invalid_evidence'
  | 'scope_or_country_mismatch'
  | 'missing_owner_approval'
  | 'missing_operation_authorization'
  | 'external_review_pending'
  | 'configuration_gap'
  | 'provider_capability_gap'
  | 'policy_violation'
  | 'sanctions_unverified'
  | 'governance_prerequisite_blocked'
  | 'unknown_registry_entity'
  | 'invalid_not_applicable_attempt';

export type ReadinessEvidenceStatus =
  | 'pending'
  | 'verified'
  | 'conditional'
  | 'expired'
  | 'revoked'
  | 'rejected'
  | 'superseded';

export type ReadinessEvidenceKind =
  | 'country_promotion_gate'
  | 'external_specialist_opinion'
  | 'external_pentest_report'
  | 'provider_live_verification'
  | 'technical_verification'
  | 'sanctions_feed_attestation'
  | 'release_governance_evidence';

export type ReadinessEvidenceClassification =
  | 'current'
  | 'missing'
  | 'expired'
  | 'revoked'
  | 'superseded'
  | 'pending'
  | 'conditional'
  | 'rejected';

export type OwnerApprovalStatus =
  | 'not_authorized'
  | 'pending_owner_approval'
  | 'pending_country_readiness'
  | 'owner_direction_confirmed'
  | 'owner_approved'
  | 'superseded'
  | 'revoked'
  | 'expired';

export type ReadinessAuditEventKind =
  | 'evidence_recorded'
  | 'evidence_verified'
  | 'evidence_conditional'
  | 'evidence_expired'
  | 'evidence_revoked'
  | 'evidence_rejected'
  | 'evidence_superseded'
  | 'approval_projected'
  | 'approval_recorded'
  | 'approval_superseded'
  | 'approval_revoked'
  | 'approval_expired'
  | 'country_promotion_attempted'
  | 'country_promotion_rejected'
  | 'country_promotion_succeeded';

export type OwnerAuthId =
  | 'AUTH-01'
  | 'AUTH-02'
  | 'AUTH-03'
  | 'AUTH-04'
  | 'AUTH-05'
  | 'AUTH-06'
  | 'AUTH-07'
  | 'AUTH-08'
  | 'AUTH-09';

export interface ReadinessBlocker {
  readonly domain: ReadinessDomain;
  readonly code: string;
  readonly class: ReadinessBlockerClass;
  readonly subcheck_id?: string | null;
  readonly evidence_id?: string | null;
  readonly owner_approval_id?: string | null;
  readonly external_gate_id?: string | null;
  readonly auth_id?: string | null;
}

export interface ReadinessCondition {
  readonly domain: ReadinessDomain;
  readonly condition_code: string;
  readonly predicate_key: string;
  readonly required_value: string;
  readonly enforceable_by: string;
}

export interface ReadinessEvidenceRef {
  readonly evidence_id: string;
  readonly evidence_code: string;
  readonly readiness_scope: ReadinessScopeKind;
  readonly domain_id: ReadinessDomainId;
  readonly country_code?: string | null;
  readonly gate_id?: string | null;
  readonly external_gate_id?: string | null;
  readonly evidence_kind: string;
  readonly status: string;
  readonly freshness_status: string;
  readonly reviewer_role: string;
  readonly verified_at?: string | null;
  readonly expires_at?: string | null;
}

export interface SubCheckEvaluation {
  readonly subcheck_id: string;
  readonly status: ReadinessStatus;
  readonly reason_code: string;
  readonly not_applicable_reason?: string | null;
}

export interface DomainReadinessEvaluation {
  readonly domain: ReadinessDomain;
  readonly status: ReadinessStatus;
  readonly subchecks: readonly SubCheckEvaluation[];
  readonly blockers: readonly ReadinessBlocker[];
  readonly conditions: readonly ReadinessCondition[];
  readonly evidence_refs: readonly ReadinessEvidenceRef[];
}

export interface ReadinessParityDisclosures {
  readonly iso_3166_1_parity: string;
  readonly iso_3166_2_official_parity: string;
}

export type CurrencySettlementModeDetail =
  | {
      readonly mode: 'single_currency_same_settlement';
      readonly currency: string;
    }
  | {
      readonly mode: 'multi_currency_or_fx_conversion';
      readonly store_base_currency: string;
      readonly presentment_currency: string;
      readonly settlement_currency: string;
      readonly transaction_conversion_enabled: boolean;
    };

export type ReadinessScopeDetail =
  | {
      readonly scope_kind: 'platform_country';
      readonly country_code: string;
    }
  | {
      readonly scope_kind: 'store_market';
      readonly store_id: string;
      readonly country_code: string;
      readonly product_kinds: readonly ProductKind[];
      readonly fulfillment_mode: ReadinessFulfillmentMode;
      readonly payment_rail_mode: ReadinessPaymentRailMode;
      readonly currency_settlement_mode: CurrencySettlementModeDetail;
    }
  | {
      readonly scope_kind: 'platform_release_governance';
      readonly release_action: ReleaseAction;
    };

export interface GlobalMarketReadinessEvaluation {
  readonly scope: ReadinessScopeDetail;
  readonly overall_status: ReadinessStatus;
  readonly platform_country_ceiling?: ReadinessStatus | null;
  readonly evaluated_at: string;
  readonly commercial_authorization_granted: boolean;
  readonly domains: readonly DomainReadinessEvaluation[];
  readonly blockers: readonly ReadinessBlocker[];
  readonly conditions: readonly ReadinessCondition[];
  readonly evidence_refs: readonly ReadinessEvidenceRef[];
  readonly parity_disclosures: ReadinessParityDisclosures;
}

export interface ReadinessStatusCounts {
  readonly ready: number;
  readonly conditional: number;
  readonly blocked: number;
  readonly pending_review: number;
  readonly unknown: number;
  readonly expired: number;
  readonly not_applicable: number;
}

export interface ReadinessPaginationMeta {
  readonly page: number;
  readonly limit: number;
  readonly total_items: number;
  readonly total_pages: number;
  readonly has_next_page: boolean;
  readonly has_prev_page: boolean;
}

export interface CountryReadinessOverviewSummary {
  readonly total_active_countries: number;
  readonly stored_supported_count: number;
  readonly stored_conditional_count: number;
  readonly stored_pending_review_count: number;
  readonly stored_blocked_count: number;
  readonly active_hard_blocked_countries_count: number;
  readonly evaluated_status_counts: ReadinessStatusCounts;
}

export interface DomainOverviewSummary {
  readonly domain: ReadinessDomain;
  readonly domain_id: ReadinessDomainId;
  readonly ordinal: number;
  readonly status_counts: ReadinessStatusCounts;
  readonly evidence_total: number;
  readonly evidence_current_count: number;
  readonly evidence_expired_count: number;
  readonly evidence_revoked_count: number;
  readonly evidence_superseded_count: number;
  readonly evidence_pending_count: number;
}

export interface ScopeCoverageSummary {
  readonly scope: ReadinessScopeKind;
  readonly evidence_total: number;
  readonly current_verified_count: number;
  readonly conditional_count: number;
  readonly pending_count: number;
  readonly expired_count: number;
  readonly revoked_count: number;
  readonly superseded_count: number;
  readonly rejected_count: number;
}

export interface EvidenceLedgerSummary {
  readonly total_records: number;
  readonly current_verified_count: number;
  readonly conditional_count: number;
  readonly pending_count: number;
  readonly expired_count: number;
  readonly revoked_count: number;
  readonly rejected_count: number;
  readonly superseded_count: number;
  readonly missing_platform_country_gates_count: number;
}

export interface OwnerAuthStatusSummary {
  readonly auth_id: string;
  readonly decision_id: string;
  readonly scope_code: string;
  readonly status: string;
  readonly effective_active: boolean;
  readonly approved_on?: string | null;
  readonly approved_at?: string | null;
}

export interface OwnerApprovalsOverviewSummary {
  readonly total_records: number;
  readonly active_approved_count: number;
  readonly owner_direction_confirmed_count: number;
  readonly pending_count: number;
  readonly not_authorized_count: number;
  readonly revoked_count: number;
  readonly superseded_count: number;
  readonly expired_count: number;
  readonly a6_b_approved_countries_count: number;
  readonly auth_01_to_09_statuses: readonly OwnerAuthStatusSummary[];
  readonly does_not_imply_authorization: boolean;
}

export interface ReleaseActionReadinessSummary {
  readonly release_action: ReleaseAction;
  readonly overall_status: ReadinessStatus;
  readonly commercial_authorization_granted: boolean;
  readonly blocker_count: number;
  readonly blocker_codes: readonly string[];
  readonly condition_count: number;
}

export interface ReleaseGovernanceOverview {
  readonly posture_source: string;
  readonly has_server_side_branch_protection: boolean;
  readonly has_server_side_env_protection: boolean;
  readonly release_workflow_quarantined: boolean;
  readonly overall_status: ReadinessStatus;
  readonly actions: readonly ReleaseActionReadinessSummary[];
}

export interface ReadinessNonActivationIndicators {
  readonly countries_marked_supported: number;
  readonly live_payment_providers_active: number;
  readonly external_tax_providers_active: number;
  readonly live_fx_providers_active: number;
  readonly active_data_residency_regions: number;
  readonly external_specialist_reviews_verified: number;
  readonly commercial_activation_permitted: boolean;
}

export interface AdminReadinessOverviewResponse {
  readonly contract_version: string;
  readonly evaluated_at: string;
  readonly read_only_projection: boolean;
  readonly commercial_authorization_granted: boolean;
  readonly overall_status: ReadinessStatus;
  readonly overall_country_readiness_status: ReadinessStatus;
  readonly overall_release_governance_status: ReadinessStatus;
  readonly status_counts: ReadinessStatusCounts;
  readonly country_summary: CountryReadinessOverviewSummary;
  readonly domain_summaries: readonly DomainOverviewSummary[];
  readonly scope_coverage: readonly ScopeCoverageSummary[];
  readonly evidence_summary: EvidenceLedgerSummary;
  readonly owner_approvals_summary: OwnerApprovalsOverviewSummary;
  readonly release_governance: ReleaseGovernanceOverview;
  readonly non_activation_indicators: ReadinessNonActivationIndicators;
  readonly parity_disclosures: ReadinessParityDisclosures;
}

export interface CountryReadinessMetadata {
  readonly country_code: string;
  readonly alpha3?: string | null;
  readonly numeric_code?: string | null;
  readonly official_name_en: string;
  readonly entity_type: string;
  readonly lifecycle_status: string;
  readonly has_iso3166_2_subdivisions: boolean;
  readonly dataset_version: string;
  readonly stored_readiness_state: string;
  readonly hard_blocked: boolean;
}

export interface OwnerApprovalRecordView {
  readonly id: string;
  readonly decision_id: string;
  readonly auth_id?: string | null;
  readonly country_code?: string | null;
  readonly scope_code: string;
  readonly event_kind: string;
  readonly status: OwnerApprovalStatus;
  readonly effective_active: boolean;
  readonly permitted_actions: readonly string[];
  readonly prohibited_actions: readonly string[];
  readonly approver_ref?: string | null;
  readonly approved_on?: string | null;
  readonly approved_at?: string | null;
  readonly expires_at?: string | null;
  readonly source_doc_path: string;
  readonly source_commit_sha: string;
  readonly source_doc_sha256: string;
  readonly supersedes_record_id?: string | null;
  readonly is_superseded_by_child: boolean;
  readonly recorded_at: string;
}

export interface AdminReadinessCountryQuery {
  readonly scope?: 'platform_country' | 'store_market';
  readonly subdivision?: string;
  readonly store_id?: string;
  readonly fulfillment_mode?: ReadinessFulfillmentMode;
  readonly payment_rail_mode?: ReadinessPaymentRailMode;
  readonly product_kind?: ProductKind;
}

export interface AdminReadinessCountryDetailResponse {
  readonly contract_version: string;
  readonly evaluated_at: string;
  readonly read_only_projection: boolean;
  readonly does_not_activate_country: boolean;
  readonly country: CountryReadinessMetadata;
  readonly evaluation: GlobalMarketReadinessEvaluation;
  readonly owner_approval_refs: readonly OwnerApprovalRecordView[];
}

export interface AdminReadinessMatrixQuery {
  readonly scope?: 'platform_country' | 'store_market';
  readonly store_id?: string;
  readonly country_code?: string;
  readonly status?: ReadinessStatus;
  readonly domain_id?: ReadinessDomainId;
  readonly fulfillment_mode?: ReadinessFulfillmentMode;
  readonly payment_rail_mode?: ReadinessPaymentRailMode;
  readonly product_kind?: ProductKind;
  readonly page?: number;
  readonly limit?: number;
}

export interface ReadinessMatrixDomainCell {
  readonly domain: ReadinessDomain;
  readonly domain_id: ReadinessDomainId;
  readonly ordinal: number;
  readonly status: ReadinessStatus;
  readonly blocker_count: number;
  readonly condition_count: number;
  readonly evidence_count: number;
}

export interface ReadinessMatrixRow {
  readonly scope_kind: ReadinessScopeKind;
  readonly country_code: string;
  readonly official_name_en: string;
  readonly store_id?: string | null;
  readonly overall_status: ReadinessStatus;
  readonly platform_country_ceiling?: ReadinessStatus | null;
  readonly commercial_authorization_granted: boolean;
  readonly blocker_count: number;
  readonly condition_count: number;
  readonly domains: readonly ReadinessMatrixDomainCell[];
}

export interface ReadinessMatrixAppliedFilters {
  readonly scope: ReadinessScopeKind;
  readonly country_code?: string | null;
  readonly status?: ReadinessStatus | null;
  readonly domain_id?: ReadinessDomainId | null;
  readonly store_id?: string | null;
}

export interface AdminReadinessMatrixResponse {
  readonly contract_version: string;
  readonly evaluated_at: string;
  readonly read_only_projection: boolean;
  readonly does_not_activate_country: boolean;
  readonly filters: ReadinessMatrixAppliedFilters;
  readonly pagination: ReadinessPaginationMeta;
  readonly items: readonly ReadinessMatrixRow[];
  readonly parity_disclosures: ReadinessParityDisclosures;
}

export interface AdminReadinessEvidenceQuery {
  readonly scope?: ReadinessScopeKind;
  readonly domain_id?: ReadinessDomainId;
  readonly country_code?: string;
  readonly store_id?: string;
  readonly status?: ReadinessEvidenceStatus;
  readonly evidence_kind?: ReadinessEvidenceKind;
  readonly classification?: ReadinessEvidenceClassification;
  readonly page?: number;
  readonly limit?: number;
}

export interface ReadinessEvidenceItemView {
  readonly id: string;
  readonly evidence_code: string;
  readonly readiness_scope: ReadinessScopeKind;
  readonly store_id?: string | null;
  readonly domain_id: ReadinessDomainId;
  readonly country_code?: string | null;
  readonly gate_id?: string | null;
  readonly external_gate_id?: string | null;
  readonly evidence_kind: ReadinessEvidenceKind;
  readonly status: ReadinessEvidenceStatus;
  readonly effective_classification: ReadinessEvidenceClassification;
  readonly is_superseded_by_child: boolean;
  readonly reviewer_role: string;
  readonly reviewer_identifier: string;
  readonly artifact_uri_or_ref: string;
  readonly artifact_sha256?: string | null;
  readonly conditions: readonly string[];
  readonly verified_at?: string | null;
  readonly expires_at?: string | null;
  readonly revoked_at?: string | null;
  readonly superseded_at?: string | null;
  readonly supersedes_evidence_id?: string | null;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface MissingEvidenceRequirement {
  readonly readiness_scope: ReadinessScopeKind;
  readonly domain_id: ReadinessDomainId;
  readonly country_code?: string | null;
  readonly gate_id?: string | null;
  readonly external_gate_id?: string | null;
  readonly evidence_kind: ReadinessEvidenceKind;
  readonly classification: 'missing';
  readonly reason_code: string;
}

export interface AdminReadinessEvidenceResponse {
  readonly contract_version: string;
  readonly evaluated_at: string;
  readonly read_only_projection: boolean;
  readonly pagination: ReadinessPaginationMeta;
  readonly items: readonly ReadinessEvidenceItemView[];
  readonly total_missing_requirements: number;
  readonly missing_requirements: readonly MissingEvidenceRequirement[];
}

export interface AdminReadinessApprovalsQuery {
  readonly decision_id?: string;
  readonly auth_id?: OwnerAuthId;
  readonly country_code?: string;
  readonly status?: OwnerApprovalStatus;
  readonly scope_code?: string;
  readonly page?: number;
  readonly limit?: number;
}

export interface AdminReadinessApprovalsResponse {
  readonly contract_version: string;
  readonly evaluated_at: string;
  readonly read_only_projection: boolean;
  readonly does_not_imply_authorization: boolean;
  readonly non_implication_notices: readonly string[];
  readonly pagination: ReadinessPaginationMeta;
  readonly items: readonly OwnerApprovalRecordView[];
}

export interface AdminReadinessAuditsQuery {
  readonly event_kind?: ReadinessAuditEventKind;
  readonly scope?: ReadinessScopeKind;
  readonly country_code?: string;
  readonly store_id?: string;
  readonly from?: string;
  readonly to?: string;
  readonly page?: number;
  readonly limit?: number;
}

export interface ReadinessAuditMetadataEntry {
  readonly key: string;
  readonly value: string;
}

export interface ReadinessAuditMetadataView {
  readonly decision_id?: string | null;
  readonly auth_id?: string | null;
  readonly scope_code?: string | null;
  readonly evidence_code?: string | null;
  readonly readiness_scope?: string | null;
  readonly domain_id?: string | null;
  readonly gate_id?: string | null;
  readonly previous_status?: string | null;
  readonly new_status?: string | null;
  readonly extra_entries: readonly ReadinessAuditMetadataEntry[];
}

export interface ReadinessAuditEventView {
  readonly id: string;
  readonly event_kind: ReadinessAuditEventKind;
  readonly evidence_id?: string | null;
  readonly owner_approval_id?: string | null;
  readonly store_id?: string | null;
  readonly country_code?: string | null;
  readonly actor_type: string;
  readonly actor_ref: string;
  readonly outcome: string;
  readonly reason_code?: string | null;
  readonly correlation_id: string;
  readonly metadata: ReadinessAuditMetadataView;
  readonly occurred_at: string;
}

export interface AdminReadinessAuditsResponse {
  readonly contract_version: string;
  readonly evaluated_at: string;
  readonly read_only_projection: boolean;
  readonly pagination: ReadinessPaginationMeta;
  readonly items: readonly ReadinessAuditEventView[];
}
