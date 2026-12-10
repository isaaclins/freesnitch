<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="../screenshot-light.png">
    <img src="../screenshot.png" alt="FreeFirewall - جدار حماية للتطبيقات على macOS" width="800">
  </picture>
</p>

<p align="center">
  <a href="../README.md">English</a> |
  <b>العربية</b> |
  <a href="README.es.md">Español</a> |
  <a href="README.ja.md">日本語</a> |
  <a href="README.zh-Hans.md">简体中文</a> |
  <a href="README.zh-Hant.md">繁體中文</a>
</p>

<h1 align="center">FreeFirewall</h1>

<p align="center">
  <b>اعرف مع من يتحدث جهازك. واحجب ما لا تثق به.</b><br>
  جدار حماية مفتوح المصدر للتطبيقات على macOS. مجاني، بدون اشتراك، بدون تتبع، بدون إعلانات.
</p>

## التثبيت

نزّل ملف `.dmg` الموقّع والموثّق من [صفحة الإصدارات](https://github.com/isaaclins/freefirewall/releases/latest) واسحب FreeFirewall إلى مجلد `/Applications`. يتطلب macOS 13 أو أحدث (Apple Silicon أو Intel). عند التشغيل الأول، اسمح للمساعد في **إعدادات النظام > عام > عناصر تسجيل الدخول والامتدادات**، ثم اسمح بامتداد النظام عندما يطلب macOS ذلك. التعليمات الكاملة في [README الإنجليزي](../README.md#install).

## لماذا FreeFirewall

Little Snitch هو المعيار الذهبي لجدار الحماية على نظام macOS، لكنه يكلّف 59 دولارًا لكل جهاز. LuLu مجاني لكنه يفتقر إلى الخريطة العالمية ومدير القواعد المتقدم. جدار الحماية المدمج في macOS يحجب الاتصالات الواردة فقط ولا يفعل شيئًا للاتصالات الصادرة.

FreeFirewall يقدّم الخيار الرابع:

- **واجهة كاملة** - عنصر شريط القوائم، خريطة العالم، مدير القواعد، تنبيهات الاتصالات.
- **مفتوح المصدر بترخيص MIT** - اقرأ الكود، عدّله، شاركه.
- **بدون تتبع** - لا تحليلات، لا تقارير أعطال ترسل إلى الخارج.
- **مبني محليًا باستخدام SwiftUI** - تطبيق Mac حقيقي، ليس نسخة منقولة.
- **موقّع وموثّق من Apple** - بدون تحذيرات Gatekeeper.

## المميزات

- مراقب شبكة بخريطة عالمية لكل اتصال نشط مع تصنيف العمليات والنطاقات والدول
- مدير قواعد كامل مع المجموعات والقوائم السوداء
- DNS over HTTPS إلى Cloudflare أو Quad9 أو Google أو أي خدمة DoH تختارها
- وكيل DNS محلي على `127.0.0.1:53` يرشّح الاستعلامات المرسلة إليه عند تفعيل Enforcement
- حجب على مستوى النطاقات عبر قوائم 1Hosts و OISD و StevenBlack و HaGeZi
- حجب على مستوى عناوين IP والمنافذ عبر مرساة `pfctl`
- ملفات تعريف (افتراضي، منزل، واي فاي عام، إغلاق محكم) تتبدّل تلقائيًا مع تغيّر الشبكة

## الملف الكامل بالإنجليزية

[README.md](../README.md)
