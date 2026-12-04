# بيانات UAV البحثية المرفقة

- المصدر: [Cyber-Physical Dataset for UAVs Under Normal Operations and Cyberattacks](https://github.com/uamughal/UAVs-Dataset-Under-Normal-and-Cyberattacks).
- الورقة المرتبطة: Cyber-Physical Intrusion Detection System for Unmanned Aerial Vehicles (IEEE, 2023).
- الترخيص: MIT، نسخة من ملف `LICENSE` محفوظة بجوار CSV.
- النسخة الأصلية: `Dataset_T-ITS.csv`، ملف CSV بحجم نحو 6.1 MB نُزّل من المستودع المنشور.
- عينة الواجهة: 72 صفًا مختارًا من الأصل، 12 صفًا لكل تصنيف من `benign` و`DoS` و`DoS attack` و`Replay` و`evil_twin` و`FDI`. الملف `frontend/samples/uav-testbed-sample.jsonl` يعيد حفظ القياسات الأصلية في حقل `raw` ويحتفظ بتصنيف المصدر في `dataset_class`.
- أُنشئ ملف العينة بواسطة `tools/prepare_uav_testbed_sample.py` مع تخطي صفوف العناوين المتكررة في CSV.

## حدود البيانات

البيانات جُمعت في منصة اختبار UAV بحثية مع رحلات benign وهجمات محددة. ليست سجلات من درون المستخدم، ولا تثبت أن هجومًا وقع على جهازه. قواعد التصنيفات في Kibana تعيد اكتشاف label المعروف داخل هذه العينة للتحقق من أن مسار الإدخال وقواعد Elastic والتنبيهات تعمل؛ لا تستخدم label كدليل على أن القاعدة تستطيع كشف هجوم مجهول.
