<p align="right"><a href="README.md">English</a> | <strong>فارسی</strong></p>

<div dir="rtl" align="center">

# مدیریت استثناهای VPN (VPN Bypass Manager)

**یک ابزار دسکتاپ آرام، آفلاین‌محور و سبک برای ویندوز ۱۰/۱۱ جهت مدیریت استثناهای دامنه‌محور و مسیریابی ترافیک دانلود در VPN.**

[![Release](https://img.shields.io/github/v/release/0antuosh0-create/vpn-bypass-manager?label=release&color=1E7A5F)](https://github.com/0antuosh0-create/vpn-bypass-manager/releases/latest)
[![CI Status](https://img.shields.io/github/actions/workflow/status/0antuosh0-create/vpn-bypass-manager/release.yml?label=build)](https://github.com/0antuosh0-create/vpn-bypass-manager/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Platform: Windows 10/11](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D6?logo=windows&logoColor=white)](https://github.com/0antuosh0-create/vpn-bypass-manager/releases)

</div>

<div dir="rtl">

با **VPN Bypass Manager** می‌توانید قوانین استثنای دامنه (Split Tunneling) و مسیریابی دانلود منیجرها را در **Arman VPN**، **v2rayN** و **PattN (هسته Xray / Aether)** از یک رابط فارسی راست‌به‌چپِ مینیمال و خوانا مدیریت کنید — بدون نیاز به ویرایش دستی فایل‌های JSON یا پایگاه داده SQLite.

## تصاویر محیط برنامه

| نمای کلی (تاریک) | نمای کلی (روشن) |
| :---: | :---: |
| ![نمای کلی تاریک](docs/screenshots/overview-dark.png) | ![نمای کلی روشن](docs/screenshots/overview-light.png) |

| قوانین دامنه (تاریک) | مسیریابی دانلود (تاریک) |
| :---: | :---: |
| ![قوانین دامنه تاریک](docs/screenshots/domains-dark.png) | ![مسیریابی دانلود تاریک](docs/screenshots/downloads-dark.png) |

---

## ویژگی‌های کلیدی

- **طراحی مینیمال و آرام:** پوسته‌های تاریک و روشن خنثی و کم‌تنش با خطوط ۱ پیکسلی ظریف، رنگ تأکیدی محدود سبز-مریمگلی، فونت **Vazirmatn** و آیکون‌های **Microsoft Fluent System Icons** — بدون درخشش، گرادیان یا شلوغی اضافی.
- **توپولوژی تعاملی شبکه و بازرس بدون پرش:** نمودار ۴ ستونه تفکیک ترافیک با تمایز واضح بین ارتباط‌های *تأییدشده* و *استنباط‌شده*، برجسته‌سازی مسیر با هاور/کلیک، پیمایش با کلیدهای جهت‌نما، میان‌برهای `Esc`/`R`، اکشن‌های سریع بازرس (کپی مقدار، فیلتر گزارش، پرش به قوانین/کلاینت) و پنل بازرس قفل‌شده با ابعاد `264×408` و اسکرول داخلی (**صفر پیکسل** تغییر چیدمان).
- **مدیریت قوانین دامنه و مسیریابی چندخروجی (Multi-Outbound):** افزودن، ویرایش، فعال/غیرفعال‌سازی، جستجو، فیلتر، افزودن گروهی و درون‌ریزی/برون‌ریزی (`JSON` / `.txt`) دامنه‌های مستقیم، همراه با **سیاست‌های مسیریابی چندخروجی** برای هدایت سایت‌ها یا برنامه‌های خاص (`tcp,udp`) از طریق سرور دوم ذخیره‌شده در `v2rayN` یا `PattN` با گروه‌بندی اشتراک‌ها (`SubItem` فقط-خواندنی و کاملاً بدون رمز). شامل محافظ نام تکراری `Remarks`، جلوگیری از نشت DNS، اولویت‌بندی شفاف هم‌پوشانی، **تستر آفلاین مسیر** («این از کجا رد میشه؟») و **پک‌های آماده** یک‌کلیکی (هوش مصنوعی، بانکی و ایرانی، گیمینگ).
- **راهنمای زمینه‌ای، System Tray و انتقال بدون رمز قوانین:** دکمه راهنمای کوتاه و صمیمی `؟` در هدر همه ۷ صفحه، منوی سریع و خلوت **System Tray** (وضعیت زنده، همگام‌سازی فوری، راه‌اندازی مجدد شرطی `v2rayN`/`PattN`) و **خروجی/ورود بدون رمز JSON** در تنظیمات (بدون اطلاعات سرور، مسیر سیستم یا داده شخصی).
- **مسیریابی ترافیک دانلود:** کنترل شفاف **مستقیم / از طریق VPN** برای دانلود منیجرها (`IDM`، `FDM`، `qBittorrent`، `JDownloader`، `aria2` و...)، پشتیبانی از دامنه‌های کمکی دانلود و قوانین پروتکل BitTorrent در v2rayN/PattN بدون تداخل با قوانین صریح دامنه. جزئیات بیشتر در [docs/DOWNLOAD_ROUTING.md](docs/DOWNLOAD_ROUTING.md).
- **همگام‌سازی هوشمند و راه‌اندازی مجدد آرام با UAC:** تشخیص اختلاف بین `registry.json`، Arman VPN، v2rayN و PattN؛ پرهیز از بازنویسی فایل‌ها و پشتیبان‌های خالی در همگام‌سازی‌های بدون تغییر؛ پشتیبان‌گیری سازگار با SQLite WAL و `fsync` پیش از هر تغییر واقعی؛ بررسی پیکربندی Xray با `xray.exe run -test`؛ پاک‌سازی خودکار هشدار ری‌استارت پس از بارگذاری مجدد هسته؛ هشدار **تداخل هم‌زمان تونل‌های TUN**؛ و راه‌اندازی مجدد `v2rayN` یا `PattN` با مجوز Windows UAC **تنها پس از تأیید صریح شما**.
- **راه‌انداز هوشمند اجرای اول:** شناسایی فقط-خواندنی سیستم شامل نسخه ویندوز، آداپتورهای فیزیکی و مجازی/TUN (از `winreg`)، کلاینت‌های VPN نصب‌شده، هسته Xray و دانلود منیجرها، همراه با امکان انتخاب دستی مسیر و خروجی گزارش عیب‌یابی بدون اطلاعات حساس.
- **پایش زنده ترافیک:** دسته‌بندی سبک آداپتورها با `psutil` و `winreg` با تفکیک دقیق بین سرعت *اندازه‌گیری‌شده* تونل و سرعت *تخمینی* مسیر مستقیم.
- **پشتیبان‌گیری و بازیابی از خطا:** تهیه نسخه پشتیبان زمان‌دار با هش SHA-256، نگهداری نسخه پایه، بازگشت به آخرین نسخه، بازیابی مجزای هر کلاینت، خروجی ZIP و ژورنال بازیابی عملیات‌های نیمه‌تمام. جزئیات در [docs/BACKUP_AND_RECOVERY.md](docs/BACKUP_AND_RECOVERY.md).
- **راست‌به‌چپ واقعی و استاندارد:** استفاده از `AlignAbsolute` در Qt6 برای تراز دقیق متون و جداول فارسی، ایزوله‌سازی چپ‌به‌راست شناسه‌های فنی (IP، دامنه، مسیر، سرعت) و میان‌برهای صفحه‌کلید (`Ctrl+1..7`، `F5`/`Ctrl+R`، `Ctrl+T`).

## ماتریس کلاینت‌های پشتیبانی‌شده

| کلاینت | استثنای دامنه | مسیریابی فرآیند / دانلود | توضیحات |
| --- | :---: | :---: | --- |
| **Arman VPN** | بله (REST API / `config.json`) | بله (آبجکت‌های v2 در `tun.programs`) | مقدار `routing.region = ""` حفظ می‌شود؛ تبدیل خودکار رشته‌های قدیمی به `{"name": ...}` |
| **v2rayN (Xray Core)** | بله (پروفایل فعال در `guiNDB.db`) | بله (قوانین فرآیند و BitTorrent) | اعتبارسنجی با `xray.exe run -test`؛ برای اعمال زنده نیازمند راه‌اندازی مجدد |
| **PattN (Aether / Xray Core)** | بله (پروفایل فعال در `guiNDB.db`) | بله (قوانین فرآیند و BitTorrent) | پشتیبانی از اسکیمای `RuleVersion`/`FinalOutboundTag`؛ جداسازی کامل از v2rayN هنگام نصب همزمان |
| **Happ، Karing، Lantern، V2RayDAR، WireSock** | شناسایی فقط-خواندنی | شناسایی فقط-خواندنی | بدون دستکاری فایل‌های پیکربندی شناسایی می‌شوند |

---

## نصب در ویندوز ۱۰/۱۱ (۶۴ بیتی)

### روش اول: نصاب ویندوز (پیشنهادی)

۱. فایل‌های **`VPNBypassManager-Setup-1.0.4.exe`** و **`SHA256SUMS.txt`** را از [آخرین نسخه منتشرشده](https://github.com/0antuosh0-create/vpn-bypass-manager/releases/latest) دریافت کنید.
۲. هش SHA-256 فایل را در PowerShell بررسی کنید:

</div>

```powershell
Get-FileHash .\VPNBypassManager-Setup-1.0.4.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

<div dir="rtl">

۳. نصاب را اجرا کنید — به‌صورت مخصوص کاربر در `%LOCALAPPDATA%\Programs\VPNBypassManager` نصب می‌شود (نیازی به دسترسی Administrator ندارد).
۴. برنامه **VPN Bypass Manager** را از منوی Start یا میان‌بر دسکتاپ اجرا کنید. در اجرای نخست، ویزارد راه‌اندازی به‌صورت فقط-خواندنی سیستم را بررسی می‌کند.

### روش دوم: نسخه قابل حمل (Portable ZIP)

فایل **`VPNBypassManager-Portable-1.0.4.zip`** را دانلود و هش SHA-256 آن را با `SHA256SUMS.txt` تطبیق دهید، سپس در پوشه‌ای دلخواه استخراج و `VPNBypassManager.exe` را اجرا کنید.

> **نکته درباره Windows SmartScreen:** نسخه‌های عمومی این پروژه متن‌باز فعلاً **بدون امضای دیجیتال** (OV/EV) منتشر می‌شوند. ممکن است ویندوز هنگام نخستین اجرا هشدار *Unknown publisher* نمایش دهد. می‌توانید صحت فایل را با `SHA256SUMS.txt` و لاگ‌های GitHub Actions بررسی کنید یا مستقیماً از سورس بسازید.

### حذف نصب

از مسیر **Settings → Apps → Installed apps → VPN Bypass Manager → Uninstall** استفاده کنید. قوانین، تنظیمات، گزارش‌ها و نسخه‌های پشتیبان شما در `%LOCALAPPDATA%\VPNBypassManager` **به‌طور پیش‌فرض حفظ می‌شوند** مگر آنکه خودتان حذف آن‌ها را تأیید کنید. حذف برنامه هیچ کلاینت VPN یا دانلود منیجری را متوقف نمی‌کند.

---

## معماری پروژه

</div>

```text
src/vpn_bypass_manager/
├── app.py                   # نقطه ورود، کنترل تک‌نمونه، فلگ --smoke-check
├── adapters/                # یکپارچه‌سازی کلاینت‌ها (base, arman_vpn, v2rayn, pattn, readonly)
├── core/                    # رجیستری، موتور همگام‌سازی، پشتیبان‌گیری، توپولوژی،
│                            # شناسایی سیستم، پایش ترافیک، راستی‌آزمایی و عیب‌یابی
└── ui/
    ├── theme.py             # پوسته‌های مینیمال تاریک/روشن، QSS و بارگذاری Vazirmatn
    ├── main_window.py       # پوسته اصلی، سایدبار RTL و اجرای پس‌زمینه با QThreadPool
    ├── pages/               # نمای کلی، قوانین دامنه، دانلود، کلاینت‌ها، گزارش، پشتیبان، تنظیمات
    ├── widgets/             # بوم توپولوژی، نمودار ترافیک، کامپوننت‌ها، دیالوگ‌ها و ویزارد
    └── assets/              # فونت‌ها، آیکون‌های Fluent (SVG) و app.ico
```

<div dir="rtl">

---

## اجرا از سورس، آزمون و بیلد محلی

### اجرای برنامه از سورس

</div>

```powershell
git clone https://github.com/0antuosh0-create/vpn-bypass-manager.git
cd vpn-bypass-manager
pip install -r requirements.txt pyinstaller pytest
pip install -e . --no-build-isolation --no-deps
python -m vpn_bypass_manager
```

<div dir="rtl">

### اجرای آزمون‌های خودکار و Smoke Check

مجموعه آزمون‌ها کاملاً ایزوله در پوشه‌های موقت اجرا می‌شود و به هیچ پیکربندی واقعی VPN دست نمی‌زند:

</div>

```powershell
python -m pytest -v
$env:QT_QPA_PLATFORM = "offscreen"
python -m vpn_bypass_manager --smoke-check
```

<div dir="rtl">

### بنچمارک عملکرد و ساخت محلی نصاب

</div>

```powershell
python scripts/benchmark_suite.py
python scripts/generate_app_icon.py
pyinstaller VPNBypassManager.spec --noconfirm --clean
"C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\VPNBypassManager.iss
```

<div dir="rtl">

---

## تضمین‌های امنیت و ایمنی

- هیچ‌گاه تنظیمات DNS ویندوز، فایروال، فایل `hosts` یا مسیرها و آداپتورهای نامرتبط سیستم را تغییر نمی‌دهد.
- هیچ اطلاعات حساسی شامل توکن API، رمز عبور، UUID یا لینک اشتراک VPN را در `registry.json`، لاگ‌ها یا خروجی عیب‌یابی ذخیره نمی‌کند.
- هیچ کلاینت VPN یا دانلود فعالی را به‌صورت بی‌صدا قطع یا راه‌اندازی مجدد نمی‌کند.
- پیش از هر تغییر پیکربندی یک نسخه پشتیبان دارای هش SHA-256 و `fsync` (با API آنلاین `backup()` برای فایل‌های SQLite) ایجاد کرده و در صورت خطا بازگشت (Rollback) انجام می‌دهد.
- در برابر کلیدهای صریح `null` در فایل‌های JSON مقاوم است و تمام تغییرات `DomainRegistry` را با `RLock` محافظت می‌کند.
- خروجی زیرفرآیندهای ویندوز با `utf-8` و جایگزینی امن کاراکترها خوانده می‌شود و بازیابی پشتیبان‌ها در برابر Path Traversal محافظت شده است.

## محدودیت‌های شناخته‌شده

- محاسبه ترافیک مستقیم از طریق کسر شمارنده TUN از کارت شبکه فیزیکی یک **تخمین** است و به‌علت سربار پروتکل‌های TLS/VLESS/WireGuard معمولاً ۲ تا ۸ درصد خطا دارد.
- شمارش دقیق بایت‌های زنده به‌تفکیک هر فرآیند نیازمند ردیابی هسته‌ای ETW/WFP است که پیاده‌سازی نشده است.
- قوانین پروتکل BitTorrent مربوط به v2rayN/PattN (هسته Xray) است؛ در Arman VPN دانلود منیجرها بر اساس نام فایل اجرایی تفکیک می‌شوند.
- تفکیک دانلودهای داخل مرورگر از وب‌گردی عادی HTTPS صرفاً با نام فرآیند ممکن نیست؛ برای کنترل دقیق‌تر از دانلود منیجر یا دامنه‌های کمکی دانلود استفاده کنید.

## مستندات تکمیلی

- [تاریخچه تغییرات (Changelog)](CHANGELOG.md)
- [راهنمای مسیریابی دانلود](docs/DOWNLOAD_ROUTING.md)
- [پشتیبان‌گیری و بازیابی](docs/BACKUP_AND_RECOVERY.md)
- [پژوهش فنی فاز ۸](docs/PHASE8_RESEARCH.md)
- [گزارش ممیزی فاز ۸](docs/PHASE8_AUDIT_REPORT.md)
- [گزارش اعتبارسنجی انتشار فاز ۹](docs/PHASE9_RELEASE_VALIDATION_REPORT.md)
- [گزارش مهندسی فاز ۱۱](docs/PHASE11_ENGINEERING_REPORT.md)
- [گزارش انتشار فاز ۱۲](docs/PHASE12_RELEASE_REPORT.md)
- [اطلاعیه کتابخانه‌های شخص ثالث](THIRD_PARTY_NOTICES.md)
- [مشارکت در پروژه](CONTRIBUTING.md)

## مجوز

منتشرشده تحت [مجوز MIT](LICENSE). آیکون‌ها از **Microsoft Fluent System Icons** (MIT) و فونت از **Vazirmatn** (SIL OFL).

</div>
