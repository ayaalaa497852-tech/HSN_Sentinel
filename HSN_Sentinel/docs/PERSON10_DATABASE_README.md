# Sentinel AI — Person 10: طبقة قاعدة البيانات (SQLite)

> دي طبقة الـ persistence: بتحفظ كل اللي الـ pipeline بيطلّعه (events → alerts → investigations → risk → responses → incidents) في SQLite، وبترجّعه تاني بنفس الشكل بالظبط.
> **مفيش Flask routes هنا، ومفيش أي agent اتعدّل.** الـ package بيعتمد على `core` و `config` بس (حسب قاعدة الـ dependency direction في `project_structure.md`).

---

## 1) الفكرة في سطرين

1. الـ orchestrator يخلّص التشغيل ويجيب `SharedState`.
2. تنادي `repo.save_state(state)` → كل حاجة تتخزن في transaction واحدة (يا كلها يا ولا حاجة).
3. بعد كده الـ UI/الـ API تقدر تنادي `repo.load_state(run_id)` أو `repo.list_incidents(...)` وهكذا.

```python
from database import Database, SentinelRepository

db = Database.from_config()          # المسار من config.py (cfg.database_path())
repo = SentinelRepository(db)

SupervisorAgent(config=cfg).run(state)   # بعد Response (زي دليل Person 9)
repo.save_state(state)                   # <- سطر Person 10

repo.list_incidents(severity="critical")            # أخطر الحوادث
repo.get_incident_detail(run_id, "incident-det-1")  # حادثة + كل اللي مربوط بيها
state_again = repo.load_state(run_id)               # SharedState كامل
```

---

## 2) الملفات

| الملف | بيعمل إيه |
|---|---|
| `database/__init__.py` | بيصدّر الأسماء المهمة (`Database`, `SentinelRepository`, الـ exceptions, `AlertRecord`, `IncidentRecord`...) |
| `database/db.py` | الاتصال بـ SQLite، إنشاء الجداول، الـ transactions، ترجمة الأخطاء |
| `database/models.py` | الـ schema (أوامر `CREATE TABLE`/`CREATE INDEX`) + الـ classes الخاصة بالـ alerts والـ incidents + دوال التحويل بين الـ objects والـ rows |
| `database/repository.py` | كل الـ CRUD وكل الـ SQL — الوحيد اللي بيكلّم الداتابيز |
| `database/sample_data.py` | بيانات تجريبية + أمر بيعمل ملف DB جاهز وملف JSON بالأمثلة |
| `tests/test_database.py` | 62 unit test |
| `docs/sample_database_records.json` | أمثلة rows من كل جدول |
| `data/sentinel_sample.db` | قاعدة بيانات جاهزة تفتحها بـ DB Browser for SQLite |

---

## 3) استخدمت إيه (التقنيات)

| المستخدم | ليه |
|---|---|
| `sqlite3` (من الـ standard library) | مفيش مكتبات خارجية جديدة؛ نفس قاعدة `Python >= 3.10 stdlib` اللي في الـ architecture |
| `dataclasses` + `Enum` | `AlertRecord` و`IncidentRecord` بنفس أسلوب `core/shared_state.py` (validation في `__post_init__`) |
| `threading.RLock` | اتصال واحد مشترك آمن مع Flask threaded، ويشتغل مع `:memory:` كمان |
| `json` | تخزين الـ lists/dicts اللي مش بنعمل بيها بحث (features, factors, findings...) كـ TEXT |
| `unittest` | نفس أسلوب باقي الفريق؛ شغال مع pytest كمان |
| `PRAGMA foreign_keys=ON` | SQLite بيقفلها افتراضيًا! من غيرها الـ relationships مش بتتحمى |
| `WAL` + `busy_timeout` (للملفات) | القراءة مبتستناش الكتابة |
| `PRAGMA user_version` + `MIGRATIONS` | نسخة الـ schema، وجاهزين لترقية الملفات القديمة مستقبلًا |

---

## 4) الجداول (18 جدول) وعلاقاتها

كل جدول مفتاحه `(run_id, <entity>_id)` — لأن الـ IDs مضمونة فريدة **جوه الـ run بس** (invariant I1)، والـ mock بيكرر `evt-0001` في كل run.

```
runs ─┬─ run_metadata
      ├─ events ◄──────────────┐ (FK)
      ├─ detections ──┬─ detection_events ──┘
      │               ├─ alerts                      (1 لكل detection)
      │               ├─ investigations ─┬─ investigation_events ─► events
      │               │                  ├─ timeline_entries
      │               │                  └─ iocs
      │               ├─ risk_assessments ──► investigations (nullable)
      │               │        └─ response_actions
      │               └─ incidents ─► investigations / risk_assessments (nullable)
      │                      └─ incident_events ─► events
      ├─ reports          (1 لكل run)
      ├─ agent_runs       (= SharedState.run_log)
      └─ agent_errors     (= SharedState.errors)
```

| الجدول | بيخزّن إيه | مصدره في المشروع |
|---|---|---|
| `schema_meta` | نسخة الـ schema وتاريخ الإنشاء | — |
| `runs` | رأس كل تشغيل (stage, source, workflow_status) | `SharedState` |
| `run_metadata` | الـ `state.metadata` كامل (JSON) | `SharedState.metadata` |
| **`events`** | **network events** | `LogEvent` (Ingestion) |
| `detections` + `detection_events` | الـ detections وربطها بالـ events (many-to-many) | `Detection` |
| **`alerts`** | **security alerts** | `state.metadata["detection.alerts"]` (Person 6) |
| **`investigations`** + `investigation_events` + `timeline_entries` + `iocs` | **investigation reports** | `Investigation` (Person 7) |
| `risk_assessments` | درجة الخطورة والترتيب | `RiskAssessment` |
| **`response_actions`** | **response recommendations** | `ResponseAction` (Person 8) |
| `reports` | تقرير الـ Response | `Report` |
| **`incidents`** + `incident_events` | **final incidents** | `state.metadata["supervisor.incidents"]` (Person 9) |
| `agent_runs`, `agent_errors` | سجل الـ pipeline والأخطاء | `run_log`, `errors` |

### أعمدة مهمة اخترتها (مش موجودة في الـ core)
- `seq` — ترتيب العنصر زي ما الـ agent طلّعه (عشان `load_state` يرجّع نفس الترتيب).
- `timestamp_epoch` (في `events`) — الوقت كرقم، عشان البحث بين وقتين يشتغل حتى لو الصيغة `Z` أو `+00:00`.
- `triage_status` + `notes` + `updated_at` (في `alerts` و`incidents`) — حالة المحلل: `open / acknowledged / resolved / false_positive`.
- `completeness` (في `incidents`) — هو `status` بتاع Person 9 (`complete`/`incomplete`)، سمّيته مختلف عشان ميتلخبطش مع `triage_status`.
- `updated_at` (في `response_actions`) — وقت آخر تغيير للحالة.

### القيود (Constraints)
- `CHECK`: `confidence` من 0 لـ 1، `risk_score` من 0 لـ 100، `priority` من 1 لـ 5، البورتات 0–65535، `bytes/duration >= 0`.
- `CHECK (automated = 0)` في `response_actions`: النظام **بيوصّي بس** (decision D3) — حتى لو حد حاول بـ SQL مباشر ميعرفش.
- `UNIQUE (run_id, detection_id)` في `alerts / investigations / risk_assessments / incidents` = واحد لكل detection (invariants I4 و I6).
- الـ FOREIGN KEYs بتطابق الـ invariants I3–I9 في `integration_contracts.md` section 9.
- مسح `run` أو `detection` بيمسح كل اللي تحته (`ON DELETE CASCADE`). مسح `event` لسه مستخدم **مرفوض**.
- مفيش `CHECK` على أعمدة الـ enums (زي `attack_type`)، عشان لو الـ Lead أضاف قيمة جديدة (minor bump) الداتابيز القديمة متتكسرش — الـ validation بيحصل في الـ core قبل الوصول للـ SQL.

### الـ Indexes (39)
كلها بتبدأ بـ `idx_` (معرّفة في `INDEX_STATEMENTS`). أهمها:
- `events`: `(run_id, timestamp_epoch)`, `src_ip`, `dst_ip`, `user`, `host`, `(run_id, event_type)`
- `detections`: `(run_id, attack_type)`, `confidence`, و`detection_events(run_id, event_id)`
- `alerts`: `(run_id, severity)`, `(triage_status, severity)`, `src_ip`
- `iocs`: `value`, `(ioc_type, value)` ← بحث "شفنا الـ IP ده قبل كده؟"
- `risk_assessments`: `(run_id, rank)`, `risk_score`
- `response_actions`: `(run_id, assessment_id)`, `(status, priority)`, `(action_type, target)`
- `incidents`: `(severity, risk_score)`, `triage_status`, `attack_type`
- الـ FKs بتاعة الـ children كمان عليها index (SQLite مبيعملهاش لوحده)

---

## 5) الأسماء بالتفصيل

### `database/db.py`
| الاسم | النوع | الوظيفة |
|---|---|---|
| `Database(path, timeout_seconds, auto_initialize)` | class | بيفتح الاتصال وبيعمل `initialize()` |
| `Database.from_config(config=None)` | classmethod | بياخد المسار من `cfg.database_path()` والـ timeout من `cfg.database.timeout_seconds` |
| `.initialize()` | method | بيعمل الجداول والـ indexes (آمن لو اتنادى أكتر من مرة) وبيكتب النسخة |
| `.transaction()` | context manager | `BEGIN`/`COMMIT`/`ROLLBACK`؛ لو متداخل بيبقى `SAVEPOINT` |
| `.execute / .executemany` | methods | أوامر الكتابة (بترجّع عدد الصفوف) |
| `.query_all / .query_one / .scalar` | methods | القراءة |
| `.table_counts()` | method | عدد الصفوف في كل جدول |
| `.integrity_problems()` | method | `integrity_check` + `foreign_key_check`؛ list فاضية = سليمة |
| `.schema_version()`, `.drop_all()`, `.close()` | methods | نسخة الـ layout، مسح كل الجداول (للتطوير)، قفل الاتصال |
| `get_database()`, `reset_database()` | functions | نسخة واحدة مشتركة (زي `get_config`) + تصفيرها في الـ tests |
| `MIGRATIONS` | dict | ترقية الـ layout من نسخة لنسخة (فاضي في v1) |
| `DatabaseError` | exception | الأب لكل الأخطاء (من `SentinelError`) |
| `DuplicateRecordError` | exception | المفتاح موجود قبل كده |
| `IntegrityViolationError` | exception | خرق FK أو CHECK أو NOT NULL |
| `RecordNotFoundError` | exception | `update_*` على صف مش موجود |

### `database/models.py`
| الاسم | الوظيفة |
|---|---|
| `DB_SCHEMA_VERSION` | نسخة الـ layout (حاليًا 1) |
| `SCHEMA_STATEMENTS`, `INDEX_STATEMENTS`, `TABLE_NAMES` | الـ DDL وأسماء الجداول |
| `TriageStatus` | enum: `open / acknowledged / resolved / false_positive` |
| `Completeness` | enum: `complete / incomplete` |
| `SEVERITY_ORDER_SQL` | ترتيب الخطورة في `ORDER BY` (critical الأول) |
| `AlertRecord` | dataclass للـ alert؛ `from_dict()` بيقبل dict بتاع Person 6 |
| `IncidentRecord` | dataclass للـ incident؛ `from_dict()` بيقبل dict بتاع Person 9 |
| `event_to_row` / `row_to_event` | `LogEvent` ⇄ صف |
| `detection_to_row` / `row_to_detection` | `Detection` ⇄ صف |
| `alert_to_row` / `row_to_alert` | `AlertRecord` ⇄ صف |
| `investigation_to_row`, `timeline_to_rows`, `iocs_to_rows`, `row_to_investigation` | `Investigation` وتفاصيله |
| `risk_to_row` / `row_to_risk` | `RiskAssessment` |
| `response_to_row` / `row_to_response` | `ResponseAction` |
| `report_to_row` / `row_to_report` | `Report` |
| `incident_to_row`, `incident_event_rows`, `row_to_incident` | `IncidentRecord` وربطها بالـ events |
| `agent_run_to_row`, `agent_error_to_row` (+ العكس) | `run_log` و`errors` |
| `run_row`, `raw_input_from_row` | رأس الـ run و`RawInput` |
| `dumps` / `loads` | JSON helpers |

### `database/repository.py` — `SentinelRepository(db)`
**القواعد:** `add_*` يضيف · `get_*` يرجّع object أو `None` · `list_*` يرجّع list · `update_*` للـ workflow بس · `delete_*` يرجّع `True/False`.
مخرجات الـ agents (events, detections, investigations, risk) **append-only**: بتضيف وتمسح، مش بتعدّل.

| المجموعة | الدوال |
|---|---|
| **Runs** | `create_run`, `update_run`, `run_exists`, `get_run`, `list_runs`, `delete_run`, `get_run_metadata`, `get_final_report` |
| **كل الـ state** | `save_state(state, replace=True)` · `load_state(run_id)` |
| **Events** | `add_event`, `add_events`, `get_event`, `list_events` (فلاتر: `src_ip, dst_ip, user, host, event_type, label, start, end, order_by_time, limit, offset`), `count_events`, `update_event_label`, `delete_event` |
| **Detections** | `add_detection`, `get_detection`, `list_detections` (`attack_type`, `min_confidence`), `delete_detection` |
| **Alerts** | `add_alert`, `get_alert`, `get_alert_for_detection`, `list_alerts` (`severity, attack_type, triage_status, src_ip`)، `update_alert_triage`, `delete_alert` |
| **Investigations** | `add_investigation`, `get_investigation`, `get_investigation_for_detection`, `list_investigations`, `delete_investigation`, `find_iocs` (بحث عبر كل الـ runs) |
| **Risk** | `add_risk_assessment`, `get_risk_assessment`, `get_risk_assessment_for_detection`, `list_risk_assessments` (`order_by="rank"|"score"|"seq"`), `delete_risk_assessment` |
| **Responses** | `add_response`, `get_response`, `list_responses` (`status, action_type, target, max_priority`), `update_response_status`, `delete_response` |
| **Report** | `save_report`, `get_report`, `delete_report` |
| **Incidents** | `add_incident`, `get_incident`, `list_incidents` (`severity, attack_type, triage_status, min_risk_score, event_id`), `update_incident_triage`, `delete_incident`, `get_incident_detail` (JOIN لكل الجداول المرتبطة) |
| **Pipeline log** | `list_agent_runs`, `list_errors` |
| **Dashboard** | `get_statistics(run_id=None)` |

### `database/sample_data.py`
`build_sample_state()` · `seed_sample_database(db)` · `dump_sample_records(db)` · `main()` · الثوابت `SAMPLE_RUN_ID`, `SECOND_RUN_ID`.

---

## 6) ربطه بالـ architecture (بدون ما أغيّر حاجة)

- **الـ alerts والـ incidents** مش جزء من `SharedState` v1.0.0؛ Person 6 بيحطها في `state.metadata["detection.alerts"]` وPerson 9 في `state.metadata["supervisor.incidents"]`. `save_state` بيقراهم من هناك.
- لو الـ Supervisor ماشتغلش، الـ incidents ببساطة مش هتتخزن (ومفيش خطأ).
- مفيش `AgentName.DATABASE`: ده مش stage في الـ pipeline، هو خدمة بتتنادى بعد الـ orchestrator. لو الفريق عايزه stage رسمي فده محتاج ACR من الـ Lead.
- الـ `raw_input.records` **مش** بتتخزن (كل record موجود أصلًا normalized في `events`)، فـ `load_state` بيرجّعها list فاضية. باقي الـ state بيرجع **مطابق 100%** (الـ test بيتأكد من `to_dict()`، invariant I10).
- `timeline_entries.event_id` عمدًا مش FK (الـ timeline وصفي، والعقد بيسمح بفجوات)؛ لكن `investigation_events` FK حقيقي.

---

## 7) التشغيل والاختبار

```bash
# من جذر المشروع sentinel_ai/
SENTINEL_ENV=testing python -m unittest tests.test_database -v     # 62 test (أو pytest tests/test_database.py)
python -m database.sample_data --db data/sentinel_sample.db --dump docs/sample_database_records.json
```

الـ tests بتغطي: إنشاء الـ schema، الـ transactions والـ rollback، ترجمة الأخطاء، round-trip كامل، atomicity (لو فيه reference مكسور مفيش حاجة بتتخزن)، نفس الـ IDs في run تاني، الـ cascade، كل الـ CRUD والفلاتر، الـ constraints (`automated`, `risk_score`...)، الإحصائيات، 4 threads بيكتبوا مع بعض، وتشغيل **agents الفريق الحقيقية** (Persons 6–9) وتخزين ناتجها وإعادة تحميله.
(الـ test الأخير بيتعمله skip أوتوماتيك لو الـ agents مش موجودة.)

## 8) ملاحظات للتكامل
- الـ `app/` يستخدم `repo.load_state(run_id).to_dict()` للتاريخ، و`repo.get_statistics()` للـ dashboard.
- `Database` بيشتغل بـ connection واحدة + lock: كويس للمشروع ده؛ لو الحمل كبر نبدّل لـ connection pool.
- مسار الملف الافتراضي `data/sentinel.db` (من `config.py`)، والـ profile `testing` بيستخدم `:memory:`.
