import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import type { Money, TextDirection } from '@ferqora/sdk';
import { useStorefront } from '../theme/ThemeContext';
import { formatMoney } from '../../lib/money';

export const SUPPORTED_STOREFRONT_LOCALES = ['en-US', 'vi-VN', 'ja-JP', 'ar-SA'] as const;
export type SupportedStorefrontLocale = (typeof SUPPORTED_STOREFRONT_LOCALES)[number];

export const LOCALE_STORAGE_KEY = 'ferqora.storefront.locale.v1';

export interface LocaleOption {
  readonly code: string;
  readonly nativeName: string;
  readonly direction: TextDirection;
}

const KNOWN_LOCALE_NAMES: Readonly<Record<string, string>> = {
  'en-US': 'English (US)',
  'en-GB': 'English (UK)',
  'vi-VN': 'Tiếng Việt (VN)',
  'ja-JP': '日本語 (JP)',
  'ar-SA': 'العربية (SA)',
  'fr-FR': 'Français (FR)',
  'de-DE': 'Deutsch (DE)',
  'es-ES': 'Español (ES)',
};

const RTL_LANGUAGES = new Set(['ar', 'he', 'fa', 'ur']);

export function normalizeLocaleTag(raw: string | null | undefined): string {
  if (!raw) return 'en-US';
  const cleaned = raw.trim().replace(/_/g, '-');
  if (!/^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8}){0,3}$/.test(cleaned)) {
    return 'en-US';
  }
  const parts = cleaned.split('-');
  return parts
    .map((part, idx) => {
      if (idx === 0) return part.toLowerCase();
      if (part.length === 4 && /^[A-Za-z]{4}$/.test(part)) {
        return part[0].toUpperCase() + part.slice(1).toLowerCase();
      }
      if ((part.length === 2 && /^[A-Za-z]{2}$/.test(part)) || /^\d{3}$/.test(part)) {
        return part.toUpperCase();
      }
      return part.toLowerCase();
    })
    .join('-');
}

export function detectTextDirection(locale: string): TextDirection {
  const lang = normalizeLocaleTag(locale).split('-')[0]?.toLowerCase() ?? 'en';
  return RTL_LANGUAGES.has(lang) ? 'rtl' : 'ltr';
}

export function extractLocalePrefixFromPath(
  pathname: string,
  enabledLocales: readonly string[]
): { localePrefix: string | null; strippedPath: string } {
  const segments = pathname.split('/').filter(Boolean);
  if (segments.length === 0) {
    return { localePrefix: null, strippedPath: '/' };
  }
  const first = segments[0];
  const matched = enabledLocales.find((loc) => loc.toLowerCase() === first.toLowerCase());
  if (!matched) {
    return { localePrefix: null, strippedPath: pathname };
  }
  const rest = segments.slice(1);
  return {
    localePrefix: matched,
    strippedPath: rest.length > 0 ? `/${rest.join('/')}` : '/',
  };
}

type MessageCatalog = Readonly<Record<string, string>>;

const MESSAGES: Readonly<Record<SupportedStorefrontLocale, MessageCatalog>> = {
  'en-US': {
    'nav.skip': 'Skip to main content',
    'nav.shopAll': 'Shop All',
    'nav.shopAllProducts': 'Shop All Products',
    'nav.trackOrder': 'Track Order',
    'nav.trackGuestOrder': 'Track Guest Order',
    'nav.searchPlaceholder': 'Search products or SKU...',
    'nav.searchLabel': 'Search catalog',
    'nav.searchBtn': 'Search',
    'nav.cart': 'Shopping Cart',
    'nav.language': 'Language',
    'nav.home': 'Home',
    'nav.products': 'Products',
    'footer.shop': 'Shop',
    'footer.allProducts': 'All Products',
    'footer.searchCatalog': 'Search Catalog',
    'footer.customerCare': 'Customer Care',
    'footer.guestLookup': 'Guest Order Lookup',
    'footer.privacy': 'Privacy & Data Rights',
    'catalog.allProducts': 'All Products',
    'catalog.all': 'All',
    'catalog.sortBy': 'Sort by',
    'catalog.sort.newest': 'Newest arrivals',
    'catalog.sort.price_asc': 'Price: Low to High',
    'catalog.sort.price_desc': 'Price: High to Low',
    'catalog.sort.title_asc': 'Name: A to Z',
    'catalog.loadError': 'Could not load catalog',
    'catalog.emptyTitle': 'No products found',
    'catalog.itemCount.one': '{count} item',
    'catalog.itemCount.other': '{count} items',
    'pdp.addToCart': 'Add to Cart',
    'pdp.addedToCart': 'Added to Cart',
    'pdp.outOfStock': 'Out of Stock',
    'pdp.backToCatalog': 'Back to catalog',
    'pdp.notFound': 'Product not found',
    'pdp.currencyLocked': 'Transaction currency stays locked to {currency}; switching language only changes display formatting.',
    'checkout.heading': 'Checkout',
    'checkout.currencyNotice': 'Payable currency: {currency} (language switching never converts prices or FX rates).',
    'checkout.timezoneNotice': 'Display time zone: {customerTz} (Store operations: {storeTz}).',
    'privacy.title': 'Privacy & Data Rights Portal',
    'privacy.intro':
      'Manage your optional marketing and analytics choices or submit a verifiable data request (access, export, correction, or erasure) for your records with {brand}. Required order confirmation, shipping, and security notifications are never disabled when you withdraw optional marketing consent.',
    'privacy.preferencesHeading': 'Communication & Consent Preferences',
    'privacy.customerId': 'Customer ID',
    'privacy.customerEmail': 'Customer Email',
    'privacy.marketingOptIn': 'Optional promotional & marketing emails (unchecked by default; withdraw anytime)',
    'privacy.analyticsOptIn': 'Optional analytics cookies (unchecked by default; withdraw anytime)',
    'privacy.savePreferences': 'Save Preferences',
    'privacy.dsar.access': 'Access my personal data',
    'privacy.dsar.export': 'Export portable copy (JSON / CSV)',
    'privacy.dsar.rectification': 'Correct inaccurate details',
    'privacy.dsar.erasure': 'Request erasure / anonymization',
    'privacy.dsar.restriction': 'Restrict processing',
    'privacy.dsar.objection': 'Object to optional processing',
    'privacy.missingFields': 'Enter your customer ID and email to save preferences.',
    'privacy.savedStatus':
      'Preferences saved. Essential order/account notices remain active ({service}); optional marketing is {marketing}.',
    'privacy.enabled': 'enabled',
    'privacy.disabled': 'disabled',
    'privacy.optedIn': 'opted in',
    'privacy.withdrawn': 'withdrawn',
    'common.notFoundTitle': 'Page not found',
    'common.notFoundDesc': 'The storefront page you requested could not be found.',
    'common.returnHome': 'Return home',
  },
  'vi-VN': {
    'nav.skip': 'Chuyển đến nội dung chính',
    'nav.shopAll': 'Tất cả sản phẩm',
    'nav.shopAllProducts': 'Xem tất cả sản phẩm',
    'nav.trackOrder': 'Tra cứu đơn hàng',
    'nav.trackGuestOrder': 'Tra cứu đơn khách',
    'nav.searchPlaceholder': 'Tìm sản phẩm hoặc mã SKU...',
    'nav.searchLabel': 'Tìm kiếm danh mục',
    'nav.searchBtn': 'Tìm kiếm',
    'nav.cart': 'Giỏ hàng',
    'nav.language': 'Ngôn ngữ',
    'nav.home': 'Trang chủ',
    'nav.products': 'Sản phẩm',
    'footer.shop': 'Cửa hàng',
    'footer.allProducts': 'Tất cả sản phẩm',
    'footer.searchCatalog': 'Tìm kiếm sản phẩm',
    'footer.customerCare': 'Chăm sóc khách hàng',
    'footer.guestLookup': 'Tra cứu đơn hàng khách',
    'footer.privacy': 'Quyền riêng tư & Dữ liệu',
    'catalog.allProducts': 'Tất cả sản phẩm',
    'catalog.all': 'Tất cả',
    'catalog.sortBy': 'Sắp xếp theo',
    'catalog.sort.newest': 'Mới nhất',
    'catalog.sort.price_asc': 'Giá: Thấp đến Cao',
    'catalog.sort.price_desc': 'Giá: Cao đến Thấp',
    'catalog.sort.title_asc': 'Tên: A đến Z',
    'catalog.loadError': 'Không thể tải danh mục',
    'catalog.emptyTitle': 'Không tìm thấy sản phẩm',
    'catalog.itemCount.one': '{count} sản phẩm',
    'catalog.itemCount.other': '{count} sản phẩm',
    'pdp.addToCart': 'Thêm vào giỏ hàng',
    'pdp.addedToCart': 'Đã thêm vào giỏ',
    'pdp.outOfStock': 'Hết hàng',
    'pdp.backToCatalog': 'Quay lại danh mục',
    'pdp.notFound': 'Không tìm thấy sản phẩm',
    'pdp.currencyLocked': 'Đơn vị tiền tệ giao dịch cố định là {currency}; đổi ngôn ngữ chỉ thay đổi định dạng hiển thị.',
    'checkout.heading': 'Thanh toán',
    'checkout.currencyNotice': 'Tiền tệ thanh toán: {currency} (đổi ngôn ngữ không bao giờ tự quy đổi tỷ giá).',
    'checkout.timezoneNotice': 'Múi giờ hiển thị: {customerTz} (Múi giờ vận hành cửa hàng: {storeTz}).',
    'privacy.title': 'Cổng Quyền riêng tư & Dữ liệu cá nhân',
    'privacy.intro':
      'Quản lý tùy chọn tiếp thị, phân tích tự nguyện hoặc gửi yêu cầu dữ liệu có xác minh (truy cập, xuất dữ liệu, chỉnh sửa hoặc xóa) cho hồ sơ của bạn tại {brand}. Thông báo đơn hàng, giao vận và bảo mật thiết yếu không bị tắt khi bạn rút lại đồng ý tiếp thị.',
    'privacy.preferencesHeading': 'Tùy chọn liên hệ & Đồng ý',
    'privacy.customerId': 'Mã khách hàng',
    'privacy.customerEmail': 'Email khách hàng',
    'privacy.marketingOptIn': 'Email khuyến mãi & tiếp thị tùy chọn (mặc định không chọn; rút lại bất cứ lúc nào)',
    'privacy.analyticsOptIn': 'Cookie phân tích tùy chọn (mặc định không chọn; rút lại bất cứ lúc nào)',
    'privacy.savePreferences': 'Lưu tùy chọn',
    'privacy.dsar.access': 'Truy cập dữ liệu cá nhân của tôi',
    'privacy.dsar.export': 'Xuất bản sao dữ liệu (JSON / CSV)',
    'privacy.dsar.rectification': 'Chỉnh sửa thông tin chưa chính xác',
    'privacy.dsar.erasure': 'Yêu cầu xóa / ẩn danh hóa',
    'privacy.dsar.restriction': 'Hạn chế xử lý dữ liệu',
    'privacy.dsar.objection': 'Phản đối xử lý tùy chọn',
    'privacy.missingFields': 'Vui lòng nhập mã khách hàng và email để lưu tùy chọn.',
    'privacy.savedStatus':
      'Đã lưu tùy chọn. Thông báo đơn hàng thiết yếu vẫn hoạt động ({service}); tiếp thị tùy chọn đang {marketing}.',
    'privacy.enabled': 'bật',
    'privacy.disabled': 'tắt',
    'privacy.optedIn': 'đã đăng ký',
    'privacy.withdrawn': 'đã hủy đăng ký',
    'common.notFoundTitle': 'Không tìm thấy trang',
    'common.notFoundDesc': 'Trang cửa hàng bạn yêu cầu không tồn tại.',
    'common.returnHome': 'Về trang chủ',
  },
  'ja-JP': {
    'nav.skip': 'メインコンテンツへスキップ',
    'nav.shopAll': 'すべての商品',
    'nav.shopAllProducts': 'すべての商品を見る',
    'nav.trackOrder': '注文状況を確認',
    'nav.trackGuestOrder': 'ゲスト注文照会',
    'nav.searchPlaceholder': '商品名またはSKUで検索...',
    'nav.searchLabel': 'カタログを検索',
    'nav.searchBtn': '検索',
    'nav.cart': 'ショッピングカート',
    'nav.language': '言語',
    'nav.home': 'ホーム',
    'nav.products': '商品一覧',
    'footer.shop': 'ショップ',
    'footer.allProducts': 'すべての商品',
    'footer.searchCatalog': '商品検索',
    'footer.customerCare': 'カスタマーサポート',
    'footer.guestLookup': 'ゲスト注文照会',
    'footer.privacy': 'プライバシーとデータ権利',
    'catalog.allProducts': 'すべての商品',
    'catalog.all': 'すべて',
    'catalog.sortBy': '並び替え',
    'catalog.sort.newest': '新着順',
    'catalog.sort.price_asc': '価格が安い順',
    'catalog.sort.price_desc': '価格が高い順',
    'catalog.sort.title_asc': '名前順 (A-Z)',
    'catalog.loadError': 'カタログを読み込めませんでした',
    'catalog.emptyTitle': '商品が見つかりません',
    'catalog.itemCount.one': '{count}点',
    'catalog.itemCount.other': '{count}点',
    'pdp.addToCart': 'カートに追加',
    'pdp.addedToCart': 'カートに追加しました',
    'pdp.outOfStock': '在庫切れ',
    'pdp.backToCatalog': 'カタログに戻る',
    'pdp.notFound': '商品が見つかりません',
    'pdp.currencyLocked': '決済通貨は {currency} に固定されています。言語切替では表示形式のみが変わります。',
    'checkout.heading': 'お会計',
    'checkout.currencyNotice': 'お支払い通貨: {currency}（言語切替による為替換算は行われません）。',
    'checkout.timezoneNotice': '表示タイムゾーン: {customerTz}（店舗基準: {storeTz}）。',
    'privacy.title': 'プライバシーとデータ権利ポータル',
    'privacy.intro':
      '{brand} における任意のマーケティング・分析設定を管理し、確認可能なデータ請求（開示・エクスポート・訂正・削除）を送信できます。任意のマーケティング同意を取り消しても、注文確認・配送・セキュリティ通知は継続されます。',
    'privacy.preferencesHeading': '通知・同意設定',
    'privacy.customerId': '顧客ID',
    'privacy.customerEmail': 'メールアドレス',
    'privacy.marketingOptIn': '任意のプロモーション・マーケティングメール（初期状態はオフ、いつでも取消可能）',
    'privacy.analyticsOptIn': '任意の分析用Cookie（初期状態はオフ、いつでも取消可能）',
    'privacy.savePreferences': '設定を保存',
    'privacy.dsar.access': '個人データの開示請求',
    'privacy.dsar.export': 'ポータブルデータのエクスポート (JSON / CSV)',
    'privacy.dsar.rectification': '不正確な情報の訂正',
    'privacy.dsar.erasure': '削除・匿名化の請求',
    'privacy.dsar.restriction': '処理の制限を請求',
    'privacy.dsar.objection': '任意処理への異議申し立て',
    'privacy.missingFields': '設定を保存するには顧客IDとメールアドレスを入力してください。',
    'privacy.savedStatus': '設定を保存しました。必須の注文通知は有効（{service}）、任意マーケティングは「{marketing}」です。',
    'privacy.enabled': '有効',
    'privacy.disabled': '無効',
    'privacy.optedIn': '同意済み',
    'privacy.withdrawn': '撤回済み',
    'common.notFoundTitle': 'ページが見つかりません',
    'common.notFoundDesc': 'お探しのストアフロントページは見つかりませんでした。',
    'common.returnHome': 'ホームに戻る',
  },
  'ar-SA': {
    'nav.skip': 'انتقل إلى المحتوى الرئيسي',
    'nav.shopAll': 'تسوق الكل',
    'nav.shopAllProducts': 'عرض جميع المنتجات',
    'nav.trackOrder': 'تتبع الطلب',
    'nav.trackGuestOrder': 'تتبع طلب الضيف',
    'nav.searchPlaceholder': 'ابحث عن المنتجات أو رمز SKU...',
    'nav.searchLabel': 'ابحث في الكتالوج',
    'nav.searchBtn': 'بحث',
    'nav.cart': 'سلة التسوق',
    'nav.language': 'اللغة',
    'nav.home': 'الرئيسية',
    'nav.products': 'المنتجات',
    'footer.shop': 'المتجر',
    'footer.allProducts': 'جميع المنتجات',
    'footer.searchCatalog': 'البحث في الكتالوج',
    'footer.customerCare': 'خدمة العملاء',
    'footer.guestLookup': 'الاستعلام عن طلب ضيف',
    'footer.privacy': 'الخصوصية وحقوق البيانات',
    'catalog.allProducts': 'جميع المنتجات',
    'catalog.all': 'الكل',
    'catalog.sortBy': 'الترتيب حسب',
    'catalog.sort.newest': 'الأحدث وصولاً',
    'catalog.sort.price_asc': 'السعر: من الأقل إلى الأعلى',
    'catalog.sort.price_desc': 'السعر: من الأعلى إلى الأقل',
    'catalog.sort.title_asc': 'الاسم: أ إلى ي',
    'catalog.loadError': 'تعذر تحميل الكتالوج',
    'catalog.emptyTitle': 'لم يتم العثور على منتجات',
    'catalog.itemCount.one': 'منتج واحد ({count})',
    'catalog.itemCount.other': '{count} منتجات',
    'pdp.addToCart': 'أضف إلى السلة',
    'pdp.addedToCart': 'تمت الإضافة إلى السلة',
    'pdp.outOfStock': 'نفذت الكمية',
    'pdp.backToCatalog': 'العودة إلى الكتالوج',
    'pdp.notFound': 'المنتج غير موجود',
    'pdp.currencyLocked': 'عملة المعاملة ثابتة على {currency}؛ تغيير اللغة يغير تنسيق العرض فقط ولا يحول العملة.',
    'checkout.heading': 'إتمام الشراء',
    'checkout.currencyNotice': 'عملة الدفع: {currency} (تبديل اللغة لا يحول الأسعار أو العملة أبداً).',
    'checkout.timezoneNotice': 'المنطقة الزمنية للعرض: {customerTz} (توقيت عمليات المتجر: {storeTz}).',
    'privacy.title': 'بوابة الخصوصية وحقوق البيانات',
    'privacy.intro':
      'تحكم في تفضيلات التسويق والتحليلات الاختيارية أو أرسل طلب بيانات قابل للتحقق (الوصول أو التصدير أو التصحيح أو المحو) لسجلاتك لدى {brand}. لا يتم تعطيل إشعارات الطلبات والشحن والأمان الضرورية عند سحب الموافقة التسويقية.',
    'privacy.preferencesHeading': 'تفضيلات التواصل والموافقة',
    'privacy.customerId': 'معرّف العميل',
    'privacy.customerEmail': 'البريد الإلكتروني للعميل',
    'privacy.marketingOptIn': 'رسائل التسويق والعروض الاختيارية (غير محددة افتراضياً ويمكن سحبها في أي وقت)',
    'privacy.analyticsOptIn': 'ملفات تعريف ارتباط التحليلات الاختيارية (غير محددة افتراضياً ويمكن سحبها في أي وقت)',
    'privacy.savePreferences': 'حفظ التفضيلات',
    'privacy.dsar.access': 'الوصول إلى بياناتي الشخصية',
    'privacy.dsar.export': 'تصدير نسخة محمولة (JSON / CSV)',
    'privacy.dsar.rectification': 'تصحيح البيانات غير الدقيقة',
    'privacy.dsar.erasure': 'طلب المحو أو إخفاء الهوية',
    'privacy.dsar.restriction': 'تقييد المعالجة',
    'privacy.dsar.objection': 'الاعتراض على المعالجة الاختيارية',
    'privacy.missingFields': 'أدخل معرّف العميل والبريد الإلكتروني لحفظ التفضيلات.',
    'privacy.savedStatus':
      'تم حفظ التفضيلات. إشعارات الطلبات الأساسية تظل نشطة ({service})؛ التسويق الاختياري: {marketing}.',
    'privacy.enabled': 'مفعّل',
    'privacy.disabled': 'معطّل',
    'privacy.optedIn': 'موافق',
    'privacy.withdrawn': 'تم السحب',
    'common.notFoundTitle': 'الصفحة غير موجودة',
    'common.notFoundDesc': 'تعذر العثور على صفحة المتجر المطلوبة.',
    'common.returnHome': 'العودة إلى الرئيسية',
  },
};

function interpolateSafe(template: string, params?: Record<string, string | number>): string {
  if (!params) return template;
  return template.replace(/\{([a-zA-Z0-9_]+)\}/g, (_match, key: string) => {
    const val = params[key];
    return val === undefined || val === null ? '' : String(val);
  });
}

function resolveCatalog(locale: string): MessageCatalog {
  const normalized = normalizeLocaleTag(locale);
  if (normalized in MESSAGES) {
    return MESSAGES[normalized as SupportedStorefrontLocale];
  }
  const lang = normalized.split('-')[0];
  const byLang = SUPPORTED_STOREFRONT_LOCALES.find((l) => l.startsWith(`${lang}-`));
  if (byLang) {
    return MESSAGES[byLang];
  }
  return MESSAGES['en-US'];
}

export function formatLocalizedDateTime(
  utcIso: string,
  locale: string,
  timeZone: string,
  options?: Intl.DateTimeFormatOptions
): string {
  const dt = new Date(utcIso);
  if (Number.isNaN(dt.getTime())) {
    return utcIso;
  }
  try {
    return new Intl.DateTimeFormat(normalizeLocaleTag(locale), {
      dateStyle: 'medium',
      timeStyle: 'short',
      timeZone,
      ...options,
    }).format(dt);
  } catch {
    return new Intl.DateTimeFormat('en-US', {
      dateStyle: 'medium',
      timeStyle: 'short',
      timeZone: 'UTC',
    }).format(dt);
  }
}

export interface I18nContextValue {
  readonly locale: string;
  readonly direction: TextDirection;
  readonly defaultLocale: string;
  readonly fallbackLocale: string;
  readonly enabledLocales: readonly string[];
  readonly localeOptions: readonly LocaleOption[];
  readonly languageSwitcherEnabled: boolean;
  readonly storeTimezone: string;
  readonly customerTimezone: string;
  readonly activeLocalePrefix: string | null;
  readonly setLocale: (nextLocale: string) => void;
  readonly t: (key: string, params?: Record<string, string | number>) => string;
  readonly tPlural: (baseKey: string, count: number, params?: Record<string, string | number>) => string;
  readonly formatCurrency: (money: Money) => string;
  readonly formatDateTime: (utcIso: string, timeZone?: string) => string;
  readonly formatNumber: (value: number) => string;
  readonly localizePath: (path: string) => string;
}

const DEFAULT_I18N: I18nContextValue = {
  locale: 'en-US',
  direction: 'ltr',
  defaultLocale: 'en-US',
  fallbackLocale: 'en-US',
  enabledLocales: SUPPORTED_STOREFRONT_LOCALES,
  localeOptions: SUPPORTED_STOREFRONT_LOCALES.map((code) => ({
    code,
    nativeName: KNOWN_LOCALE_NAMES[code] ?? code,
    direction: detectTextDirection(code),
  })),
  languageSwitcherEnabled: true,
  storeTimezone: 'UTC',
  customerTimezone: 'UTC',
  activeLocalePrefix: null,
  setLocale: () => {},
  t: (key, params) => interpolateSafe(MESSAGES['en-US'][key] ?? key, params),
  tPlural: (baseKey, count, params) => {
    const form = count === 1 ? 'one' : 'other';
    return interpolateSafe(MESSAGES['en-US'][`${baseKey}.${form}`] ?? `${baseKey}.${form}`, {
      count,
      ...params,
    });
  },
  formatCurrency: (money) => formatMoney(money, 'en-US'),
  formatDateTime: (utcIso, tz = 'UTC') => formatLocalizedDateTime(utcIso, 'en-US', tz),
  formatNumber: (value) => new Intl.NumberFormat('en-US').format(value),
  localizePath: (path) => path,
};

const I18nContext = createContext<I18nContextValue>(DEFAULT_I18N);

function detectBrowserTimezone(fallback: string): string {
  try {
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
    return tz && tz.trim().length > 0 ? tz : fallback;
  } catch {
    return fallback;
  }
}

export function I18nProvider({ children }: { readonly children: React.ReactNode }): React.JSX.Element {
  const { client, config, configReady } = useStorefront();
  const location = useLocation();
  const navigate = useNavigate();

  const [defaultLocale, setDefaultLocale] = useState<string>(() => normalizeLocaleTag(config.defaultLocale || 'en-US'));
  const [fallbackLocale, setFallbackLocale] = useState<string>('en-US');
  const [enabledLocales, setEnabledLocales] = useState<readonly string[]>(SUPPORTED_STOREFRONT_LOCALES);
  const [languageSwitcherEnabled, setLanguageSwitcherEnabled] = useState<boolean>(true);
  const [storeTimezone, setStoreTimezone] = useState<string>('UTC');
  const [selectedLocale, setSelectedLocale] = useState<string>(() => {
    if (typeof window !== 'undefined') {
      const saved = window.localStorage.getItem(LOCALE_STORAGE_KEY);
      if (saved) return normalizeLocaleTag(saved);
    }
    return normalizeLocaleTag(config.defaultLocale || 'en-US');
  });

  const { localePrefix, strippedPath } = useMemo(
    () => extractLocalePrefixFromPath(location.pathname, enabledLocales),
    [enabledLocales, location.pathname]
  );

  // URL prefix wins over localStorage; never forces a redirect loop
  const locale = useMemo(() => {
    const candidate = localePrefix ?? selectedLocale;
    const match = enabledLocales.find((l) => l.toLowerCase() === candidate.toLowerCase());
    return match ?? defaultLocale;
  }, [defaultLocale, enabledLocales, localePrefix, selectedLocale]);

  const direction = useMemo(() => detectTextDirection(locale), [locale]);
  const customerTimezone = useMemo(() => detectBrowserTimezone(storeTimezone), [storeTimezone]);

  // Sync authoritative store localization config from API (if supported by client)
  useEffect(() => {
    if (!configReady || typeof client.storefrontGetLocalization !== 'function') return;
    let active = true;
    client
      .storefrontGetLocalization({ locale: localePrefix ?? selectedLocale })
      .then((res) => {
        if (!active || !res) return;
        const normDefault = normalizeLocaleTag(res.default_locale || 'en-US');
        const normFallback = normalizeLocaleTag(res.fallback_locale || normDefault);
        const normEnabled =
          Array.isArray(res.enabled_locales) && res.enabled_locales.length > 0
            ? res.enabled_locales.map(normalizeLocaleTag)
            : [normDefault];
        setDefaultLocale(normDefault);
        setFallbackLocale(normFallback);
        setEnabledLocales(normEnabled);
        setLanguageSwitcherEnabled(res.show_language_switcher !== false);
        setStoreTimezone(res.default_timezone || 'UTC');
      })
      .catch(() => {
        // Keep safe local defaults when offline or mocked
      });
    return () => {
      active = false;
    };
  }, [client, configReady, localePrefix, selectedLocale]);

  // Reflect active BCP 47 language and RTL/LTR direction on <html>
  useEffect(() => {
    if (typeof document === 'undefined') return;
    document.documentElement.lang = locale;
    document.documentElement.dir = direction;
  }, [direction, locale]);

  const setLocale = useCallback(
    (nextRaw: string) => {
      const normalized = normalizeLocaleTag(nextRaw);
      const match = enabledLocales.find((l) => l.toLowerCase() === normalized.toLowerCase()) ?? defaultLocale;
      setSelectedLocale(match);
      if (typeof window !== 'undefined') {
        try {
          window.localStorage.setItem(LOCALE_STORAGE_KEY, match);
        } catch {
          // Ignore storage quota / private-browsing failures
        }
      }
      // If user is currently on a locale-prefixed URL, swap the prefix cleanly without loops
      if (localePrefix && localePrefix.toLowerCase() !== match.toLowerCase()) {
        const nextPath = strippedPath === '/' ? `/${match}` : `/${match}${strippedPath}`;
        navigate(`${nextPath}${location.search}${location.hash}`, { replace: true });
      }
    },
    [defaultLocale, enabledLocales, localePrefix, location.hash, location.search, navigate, strippedPath]
  );

  const catalog = useMemo(() => resolveCatalog(locale), [locale]);
  const fallbackCatalog = useMemo(() => resolveCatalog(fallbackLocale), [fallbackLocale]);

  const t = useCallback(
    (key: string, params?: Record<string, string | number>): string => {
      const template = catalog[key] ?? fallbackCatalog[key] ?? MESSAGES['en-US'][key] ?? key;
      return interpolateSafe(template, params);
    },
    [catalog, fallbackCatalog]
  );

  const tPlural = useCallback(
    (baseKey: string, count: number, params?: Record<string, string | number>): string => {
      let rule: Intl.LDMLPluralRule = count === 1 ? 'one' : 'other';
      try {
        rule = new Intl.PluralRules(locale).select(count);
      } catch {
        rule = count === 1 ? 'one' : 'other';
      }
      const keyWithRule = `${baseKey}.${rule}`;
      const fallbackKey = `${baseKey}.other`;
      const template =
        catalog[keyWithRule] ??
        catalog[fallbackKey] ??
        MESSAGES['en-US'][keyWithRule] ??
        MESSAGES['en-US'][fallbackKey] ??
        baseKey;
      return interpolateSafe(template, { count, ...params });
    },
    [catalog, locale]
  );

  const formatCurrency = useCallback((money: Money) => formatMoney(money, locale), [locale]);

  const formatDateTime = useCallback(
    (utcIso: string, tz?: string) => formatLocalizedDateTime(utcIso, locale, tz ?? customerTimezone),
    [customerTimezone, locale]
  );

  const formatNumber = useCallback(
    (value: number) => {
      try {
        return new Intl.NumberFormat(locale).format(value);
      } catch {
        return String(value);
      }
    },
    [locale]
  );

  const localizePath = useCallback(
    (path: string): string => {
      const normalizedPath = path.startsWith('/') ? path : `/${path}`;
      if (!localePrefix) {
        return normalizedPath;
      }
      return normalizedPath === '/' ? `/${localePrefix}` : `/${localePrefix}${normalizedPath}`;
    },
    [localePrefix]
  );

  const localeOptions = useMemo<readonly LocaleOption[]>(
    () =>
      enabledLocales.map((code) => ({
        code,
        nativeName: KNOWN_LOCALE_NAMES[code] ?? code,
        direction: detectTextDirection(code),
      })),
    [enabledLocales]
  );

  const value = useMemo<I18nContextValue>(
    () => ({
      locale,
      direction,
      defaultLocale,
      fallbackLocale,
      enabledLocales,
      localeOptions,
      languageSwitcherEnabled,
      storeTimezone,
      customerTimezone,
      activeLocalePrefix: localePrefix,
      setLocale,
      t,
      tPlural,
      formatCurrency,
      formatDateTime,
      formatNumber,
      localizePath,
    }),
    [
      customerTimezone,
      defaultLocale,
      direction,
      enabledLocales,
      fallbackLocale,
      formatCurrency,
      formatDateTime,
      formatNumber,
      languageSwitcherEnabled,
      locale,
      localeOptions,
      localePrefix,
      localizePath,
      setLocale,
      storeTimezone,
      t,
      tPlural,
    ]
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nContextValue {
  return useContext(I18nContext);
}
