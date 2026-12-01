# zvolrescue

**Відкрита утиліта для forensic-аналізу та відновлення даних ZFS**

`zvolrescue` читає пули ZFS напряму з дисків або образів дисків — без
імпорту в ядро і без жодного запису в них — та відновлює dataset-и, з
основним фокусом на **zvol** (диски bhyve/VM, iSCSI-таргети, томи
контейнерів), на будь-якій transaction group (TXG), яка ще є на диску.
Також формує forensic-звіти: історію міток та uberblock-ів, часову шкалу
створення/знищення dataset-ів і хеш-верифіковані логи витягання.

**Мова:** Rust | **Ліцензія:** BSD 3-Clause | **Статус:** v0.9.18 (див. [CHANGELOG.uk.md](CHANGELOG.uk.md)) — `scan`, `list` і `dump` працюють на stripe, mirror, RAIDZ1/2/3 і dRAID пулах (відновлення за парністю відсутніх і тихо зіпсованих колонок, розподілені spare), gang-блоках, з checksum-ами fletcher/sha256/sha512/blake3/skein/edonr (усі алгоритми OpenZFS), стисненням lz4/zstd/gzip/lzjb/zle, `--resume` і масовим `-r`; шифровані dataset-и: `list` показує suite і формат ключа, `dump --key` (raw/hex/passphrase/prompt) розшифровує (етап 3; без ZIL). Пули, у яких зникли мітки, теж читаються: нульова точка з уцілілого уберблока, член, прив'язаний до листа, який називають сусіди — або до листа, який називає його власний диск: GPT-мітка, `gptid` чи `glabel`, — розкладка, задана руками, і підтверджена розкладка, виписана назад як мітка. Кожен `ashift` від 9 до 13 перевіряється, 9, 12 і 13 — проти `zdb`. На кожному пуші перевіряються граф залежностей і таблиця імпортів кожного бінарника, кожен парсер fuzz-иться, юніт-тести дискового формату виконуються під Miri; файли релізу підписані без ключа. Цей інструмент читає справні носії: перше відмовлене читання на пристрої зупиняє роботу (код 7), ніщо не читається двічі, а диск із дефектами — спершу для імаджера (ТЗ N-10). Пам'ять і пропускна здатність вимірюються на кожному пуші на щільних томах по 512 МіБ, на дзеркалі й raidz2, а власний декодер zstd — проти libzstd на тих самих блоках. Звірено з userland OpenZFS (`ztest`/`zdb`) у CI і прогнано на справжніх ядрах: вбудований OpenZFS Ubuntu 26.04 і 24.04, `zfs-dkms` Debian 13 і 12, OpenZFS базової системи FreeBSD 15.1 і 14.5 та rescue-образ mfsBSD 14.2, на пулах, створених ядром, кожен застосовний сценарій матриці проходить ([REALWORLD-TESTS](docs/REALWORLD-TESTS.uk.md)). Див. [ТЗ](docs/SPEC.uk.md).

[English version](README.md) | [ТЗ українською](docs/SPEC.uk.md) | [Technical specification](docs/SPEC.md) | [ТЗ супутніх інструментів](docs/COMPANIONS.uk.md) | [Налагодження на тестовому пулі](docs/DEBUGGING.uk.md) | [Матриця тестів на реальних системах](docs/REALWORLD-TESTS.uk.md)

> **Щойно втратили zvol?** *Негайно* припиніть будь-який запис у пул
> (`zpool export` або вимкніть хост), потім зніміть образи дисків. ZFS
> швидко перевикористовує звільнені блоки; кожен запис звужує вікно
> відновлення.

## Навіщо

У ZFS немає `undelete`. Коли dataset знищено помилково або пул не
імпортується після апаратного збою, наявні варіанти не влаштовують:

| Інструмент | Обмеження |
|---|---|
| `zpool import -F` / `-T <txg>` | Відкочує **весь пул**, змінює його і працює лише поки живі старі uberblock-и (хвилини). |
| `zdb` | Налагоджувач, а не процес відновлення; падає на пошкоджених метаданих. |
| Скрипти типу `zfs_revert` | Перезаписують uberblock-и **на місці** на живих пристроях. |
| Klennet ZFS Recovery, UFS Explorer, ReclaiMe | Закритий код, лише Windows, дорого, не аудитується. |

`zvolrescue` задуманий як інструмент, який можна запустити на
rescue-системі над read-only доказами і результат якого можна захистити
у звіті.

## Перш ніж почати: диск чи його образ?

`zvolrescue` читає **справні носії**: файли-образи, клони або диски, що
читаються чисто (ТЗ N-10). Це не імаджер, і з несправним диском він не
працює. Фізичне і логічне відновлення — різні ремесла: диск із дефектами
— bad-сектори, деградуюча головка, SSD із дірками в трансляції — спершу
знімають в образ інструментом, збудованим для цього, який знає рід дефекту
і коли зупинитись (`ddrescue` з mapfile для простого випадку; PC-3000 із
Data Extractor або HDDSuperClone там, де дефект треба спершу зрозуміти).
Потім цей інструмент працює з образом і його картою (`--map
ОБРАЗ=MAPFILE`, ТЗ F-72).

На пристрої інструмент читає послідовно, жодної адреси не просить двічі й
ніколи не шукає по поверхні. Перше читання, яке пристрій відмовив, зупиняє
роботу з кодом виходу 7: інцидент — пристрій, зміщення в байтах і LBA,
довжина, помилка, час — на stderr і в записі доказів, а повідомлення
каже, що робити далі. Нічого не повторюється. `--device-may-fail` —
єдиний шлях повз цю зупинку, для оператора, який зважив і потребує один
невеликий об'єкт із диска, образ якого зняти неможливо: кожен відмовлений
діапазон пропускається один раз, а після восьми інцидентів робота все
одно зупиняється.

## Одна атомарна утиліта

`zvolrescue` робить одну роботу: перетворює on-disk структури ZFS на
звичайний образ одного dataset-у. Це один статичний бінарник із трьома
командами, без конфігурації, демона, плагінів і мережі. Однакові аргументи
над однаковим evidence завжди дають однакові байти. Forensic-часові шкали,
carving, звіти та файлове відновлення — *супутні інструменти*, що
використовують ті самі бібліотеки; режимами основного бінарника вони не
стають ніколи.

## Можливості

* **Цілі диски або розділи** — коли дано образ цілого диска, GPT чи MBR каже, де починався ZFS-розділ і якої він був довжини; звідти нічого не береться, доки там не зійдеться контрольна сума мітки.
* **Read-only за побудовою** — evidence відкривається `O_RDONLY`; вивід ніколи не потрапить на вхідний пристрій.
* **Без ядрового ZFS** — чистий userland; працює там, де `zfs.ko` не завантажено або пул не імпортується.
* **Будь-який стан пулу** — здоровий, degraded, знищений, пошкоджені мітки, відсутні vdev (поки дозволяє надлишковість).
* **Будь-який TXG** — вибір явно, за часом або «останній, де цей dataset ще був».
* **Мітки знищені** — коли перезаписані всі `vdev_phys`, нульову точку vdev усе одно фіксує один уцілілий уберблок: верифікатором його контрольної суми є власний зсув, тож `scan` відновлює базу (і колишній розмір vdev) навіть після того, як розділ створили в іншому місці.
* **Член зовсім без міток** — конфігурація сусідів усе одно називає лист, яким він мусить бути, а `--assume-member PATH` з'ясовує, який саме, читаючи через нього пул; кожен блок перевіряється контрольною сумою, тож пристрій, який не належить цьому пулу, відхиляється, а не приймається на віру.
* **Міток нема ніде** — `--hints FILE` описує розкладку так, як це робив би шаблон `vdev_phys` (ashift, тип vdev, члени по порядку), і інструмент читає через нього; історія TXG і кореневі вказівники беруться з уберблоків, які сходяться з власними зсувами. `--search-order` з'ясовує порядок членів, який приймають контрольні суми, а `scan --emit-label` виписує підтверджену розкладку назад як мітку, щоб покласти її на *копію* диска, — власну мітку пулу, з GUID і можливостями, які записано в його конфігурації в MOS, тож `zdb` такі копії відкриває.
* **Повне покриття on-disk можливостей** — реконструкція stripe/mirror/RAIDZ1-3/dRAID; `lz4`, `zstd`, `gzip`, `lzjb`, `zle`; `fletcher`, `sha256/512`, `skein`, `edonr`, `blake3`; embedded та gang-блоки; шифровані dataset-и з наданим ключем.
* **Sparse-aware витягання** zvol у сирі образи з поблочною перевіркою checksum, продовженням та режимом `--strict`.
* **Машиночитний вивід** — `-f json` усюди, append-only лог evidence, SHA-256 кожного входу й виходу.
* **`--debug`** — траса кожного рішення читання з hex-дампами того, що пішло не так, для [звірки зі справжнім пулом](docs/DEBUGGING.uk.md).

## CLI

```
zvolrescue scan  DEV... [--zero-point] [--psize BYTES]      що тут є: мітки, пул, вікно TXG, топологія
zvolrescue list  POOLSPEC [--txg N|--before TS] [--diff TXG2] [-r]
                                                           dataset-и / zvol / знімки на TXG
zvolrescue dump  DATASET POOLSPEC -o OUT.img [--txg N] [--strict] [--key KEYSPEC] [--resume] [-r]
                                                           витягти, перевірити кожен блок, надрукувати SHA-256; -r: усі томи під DATASET у каталог
```

```sh
# Які TXG ще доступні на цих дисках?
zvolrescue scan -v /dev/ada0p3 /dev/ada1p3

# Усі чотири мітки перезаписані: де насправді починається цей vdev?
zvolrescue scan --zero-point /dev/ada0p3

# Коли зник pool/vm/disk0 і на якому TXG він ще був?
zvolrescue list /dev/ada0p3 /dev/ada1p3 -r | grep disk0

# Витягти його з того TXG з перевіркою кожного блоку.
zvolrescue dump pool/vm/disk0 /dev/ada0p3 /dev/ada1p3 --txg 4816230 \
    --strict -o /mnt/rescue/disk0.img --evidence-log case42.jsonl
```

```
zvoltimeline POOLSPEC [--from TXG] [--to TXG] [--dataset NAME|GUID] [--pending]
                                                           історія пулу: що існувало на кожному TXG і що потрібно знищеним
```

```sh
# Що сталося з пулом і на якому TXG том ще був?
zvoltimeline /dev/ada0p3 /dev/ada1p3 --dataset pool/vm/disk0

# Чи знищене ще фізично лежить на диску?
zvoltimeline /dev/ada0p3 /dev/ada1p3 --pending
```

Кожен рядок `destroyed` несе останній TXG, який ще посилався на об'єкт, і
точну команду `zvolrescue dump`, що поверне його, — з перенесеними
`--hints`, `--image` та `--assume-member` цього ж запуску, тож вона
спрацює там, де спрацювала сама історія.

```
zvolcarve scan    POOLSPEC -o DIR [--volblocksize BYTES] [--levels N] [--txg FROM..TO]
                                  [--size MIN..MAX] [--like DATASET] [--strict-profile] [--resume]
                                  [--compressed lz4,lzjb,gzip,zstd|none]
zvolcarve list    DIR
zvolcarve dump    DIR CANDIDATE POOLSPEC -o OUT.img [--size BYTES] [--strict] [--resume]
                                                           томи, на які вже не вказує жоден uberblock
```

```sh
# Тому нема на жодній транзакційній групі, яку ще тримає кільце.
# Його блоків це не стосується: шукаємо їх у сирому просторі.
zvolcarve scan /dev/ada0p3 /dev/ada1p3 -o /case42/carve --like pool/vm/disk1
zvolcarve list /case42/carve
zvolcarve dump /case42/carve c0001 /dev/ada0p3 /dev/ada1p3 -o disk0.img
```

Викарбуваний dnode знає, скільки в нього було блоків, а не на який
розмір зроблено том. Те, що всередині, зазвичай знає: `list` показує
знайдену файлову систему і розмір, на який її зробили, а `dump` бере
його, коли `--size` не задано.

Профіль — це фільтр, а не припущення: кандидат, який збігся з усім, про
що просили, має оцінку вище 0.5, а той, що ні, — нижче; порожній перелік
каже, яке саме поле його спорожнило. Ніщо не вважається правильним через
те, що збіглося: кожен блок, який читає `dump`, перевіряється своєю
контрольною сумою, як і в основному бінарнику.

```
zvolfiles list    DATASET POOLSPEC [--txg N] [--key KEYSPEC] [--path PATH] [-R]
zvolfiles extract DATASET POOLSPEC [--txg N] [--key KEYSPEC] [--path PATH]... -o DIR [--strict]
zvolfiles objects DATASET POOLSPEC [--txg N] [--key KEYSPEC] -o DIR
                                                           файли з файлового dataset-а
```

```sh
# Що там є і що з нього вийшло.
zvolfiles list pool/home /dev/ada0p3 /dev/ada1p3 -R --txg 4816229
zvolfiles extract pool/home /dev/ada0p3 /dev/ada1p3 -o /mnt/rescue/home

# POSIX-метадані надто пошкоджені, щоб їх обійти: беремо об'єкти.
zvolfiles objects pool/home /dev/ada0p3 -o /mnt/rescue/objects
```

```
zvolreport build  LOG... -o report.json [--md report.md] [--case ID] [--examiner NAME]
                                                             [--sign KEYFILE]
zvolreport verify report.json [--evidence-root DIR] [--outputs-root DIR] [--key KEYFILE]
zvolreport keygen -o KEY
                                                           логи evidence як один документ — і перевірка цього документа
```

```sh
# Кожен інструмент дописує в один лог; звіт зводить їх докупи.
zvolrescue --hash-inputs --evidence-log case42.jsonl scan /dev/ada0p3 /dev/ada1p3
zvolrescue --evidence-log case42.jsonl dump pool/vm/disk0 /dev/ada0p3 /dev/ada1p3 -o disk0.img
zvolreport build case42.jsonl -o report.json --md report.md --case 42 --examiner "…" \
    --sign case42.key

# Згодом, на іншій машині: чи все ще те, що каже звіт?
zvolreport verify report.json --outputs-root /mnt/case42 --key case42.key.pub

# …а підпис будь-хто перевірить і взагалі без цього інструмента:
openssl pkeyutl -verify -pubin -inkey case42.key.pub -rawin \
    -in report.json -sigfile report.json.sig
```

### Супутні інструменти (окремі бінарники в тому ж workspace)

Описані в [docs/COMPANIONS.uk.md](docs/COMPANIONS.uk.md).

| Інструмент | Робота |
|---|---|
| `zvoltimeline` | **уже є** — TXG ↔ час ↔ створення/знищення dataset-ів |
| `zvolcarve` | **уже є** — знайти томи, чиї uberblock-и вже зникли, і видобути їх |
| `zvolreport` | **уже є** — зведений звіт із ланцюжком SHA-256 і підписом Ed25519 |
| `zvolfiles` | **уже є** — файлове відновлення з файлових dataset-ів |

## Дорожня карта

| Етап | Обсяг | Стан |
|---|---|---|
| 0 — Bootstrap | Скелет репо, ТЗ, CI (FreeBSD + Linux), генератор fixture-пулів, `scan` | готово |
| 1 — MVP | `list`, `dump` на single/mirror пулах; поширені стиснення та checksum-и; JSON-вивід | готово |
| 2 — Надлишковість та цілісність | Реконструкція RAIDZ/dRAID, усі checksum-и, `--strict`, `--resume`, масове витягання | готово |
| 3 — Forensics | Шифровані dataset-и; супутні інструменти `zvoltimeline`, `zvolcarve`, `zvolreport` | готово |
| 4 — Файлові системи | Супутній інструмент `zvolfiles`: дампи об'єктів, потім файлове відновлення ZPL | готово (`v0.8.5` закрив функціональні рядки) |
| 0.9.x — Валідація та пакування | аудит (граф залежностей, таблиці імпортів, fuzzing, Miri, підписані релізи), матриця на справжніх ядрах Ubuntu, Debian, FreeBSD і mfsBSD та на власній машині по ssh, порт, `.deb` і PKGBUILD, золотий образ і матриця пошкоджень над ним | `v0.9.9`, див. [CHANGELOG](CHANGELOG.uk.md) |
| 1.0.0 | те, чого не дасть жоден CI: три реальні інциденти із задокументованими результатами ([REALWORLD-TESTS](docs/REALWORLD-TESTS.uk.md#інциденти): що вважається інцидентом і скрипт, яким його записують) | записано 0 із 3 |
| Далі | TUI, вивід потоку `zfs send`, плагіни карвінгу гостьових файлових систем, порт у дереві портів FreeBSD і PKGBUILD в AUR, читання `raidz_expansion` замість відмови | не почато |

Деталі, вимоги та критерії приймання: [docs/SPEC.uk.md](docs/SPEC.uk.md).

## Структура репозиторію

```
README.md, README_UK.md     цей файл (EN / UK)
docs/SPEC.md                технічне завдання (ТЗ), англійською — джерело істини
docs/SPEC.uk.md             те саме українською
docs/COMPANIONS.uk.md       ТЗ супутніх інструментів (UK); COMPANIONS.md — англійською
docs/DEBUGGING.uk.md        як звіряти з тестовим пулом у VM через zdb і --debug
docs/REALWORLD-TESTS.uk.md  матриця реальних прогонів: середовища, сценарії, як запускати, пастки формату, результати
docs/RELEASING.md           як робиться реліз і що release-workflow робить із тегом
docs/research/              аналізи схожих інструментів, нотатки про on-disk формат
Cargo.toml                  cargo workspace
crates/zvolrescue/          основний бінарник (scan / list / dump)
crates/zvoltimeline/        історія пулу з його транзакційних груп
crates/zvolreport/          логи evidence, зведені в один перевірюваний документ
crates/zvolcarve/           скан сирого простору по томах, на які вже ніщо не вказує
crates/zvolfiles/           ZFS POSIX layer: каталоги, файли, симлінки — або сирий дамп об'єктів
crates/zvol-common/         спільна CLI-обв'язка (лог evidence, коди виходу, POOLSPEC)
crates/zvolrescue-io/       read-only доступ до пристроїв/образів (єдиний crate з `unsafe`)
crates/zfs-ondisk/          чисті парсери on-disk структур (мітки, nvlist, uberblock-и, blkptr, dnode, ZAP)
crates/zfs-read/            обхід пулу: реконструкція vdev, zio, dmu, dsl, витягання zvol, carving
crates/edonr/               порт checksum Edon-R з OpenZFS (CDDL), ізольований
fuzz/                       cargo-fuzz target-и
tests/                      інтеграційні тести на fixture-пулах, крос-перевірка з ztest, перевірка man-сторінок, бенчмарки
tests/golden/               золотий образ: його будівник, матриця пошкоджень (run-matrix.py), піновані суми опублікованого образу
tests/realworld/            скрипт матриці на справжньому ядрі, скрипт для mfsBSD, ssh-шлюз
man/                        man-сторінка для кожної програми
packaging/                  порт FreeBSD, збирач .deb, PKGBUILD
.github/workflows/          CI на кожен пуш; на вимогу: матриця реальних прогонів, матриця по ssh, публікація золотого образу й захоплення оракула; реліз
```

## Встановлення

Кожен тегований реліз містить статичні бінарники без залежностей (див.
[Releases](https://github.com/click0/zvolrescue/releases)):
`zvolrescue-<версія>-x86_64-linux-musl`, `…-aarch64-linux-musl`,
`…-amd64-freebsd`, ті самі три для `zvoltimeline`, `zvolreport`,
`zvolcarve` і `zvolfiles`, а також `SHA256SUMS`. Файли для Linux — збірки
musl, працюють на будь-якому дистрибутиві; файл для FreeBSD має влінковану
власну libc FreeBSD і працює на будь-якій системі 15.x. Він зібраний на
15.x і несе ABI системних викликів цієї гілки, тож 15.x — те, для чого він
є; матриця на справжніх ядрах показує, що він працює і на FreeBSD 14.5, і
на mfsBSD 14.2, rescue-образі (mfsBSD 15 ще нема), але на 14.x
підтримуваний шлях — збирати з джерел:
`pkg install rust && cargo build --release`. Один виняток: файли
`amd64-freebsd` версій v0.9.7 і раніших злінковані
динамічно з базовими бібліотеками FreeBSD 15, які є в кожній системі 15.x;
починаючи з наступного тега release-workflow робить їх статичними і
відмовляється випускати реліз із динамічно злінкованим файлом. А поки що
статичну FreeBSD-збірку будь-якого коміту чи тега можна отримати на
вимогу: Actions → «FreeBSD static binaries» → Run workflow; артефакт
містить п'ять програм, кожну перевірено через `file`, і їхній
`SHA256SUMS`. Скопіюйте бінарник на рятувальний носій і запускайте;
встановлювати нічого не треба.
Або поставте пакет: на Debian і Ubuntu — `sudo apt install
./zvolrescue_<версія>_amd64.deb` (чи `_arm64.deb`) з того самого релізу; на
FreeBSD порт у `packaging/freebsd/sysutils/zvolrescue` збирається і
ставиться через `make install` (у дереві портів ще нема); на Arch і CachyOS
у `packaging/aur` лежить PKGBUILD (в AUR ще нема): `makepkg -si` у його
копії. Кожен ставить п'ять програм і їхні man-сторінки, а `man zvolrescue`
— довідник з кожної опції; CI збирає і ставить усі три на кожному пуші. Перевірка:
`sha256sum -c SHA256SUMS`, а сам `SHA256SUMS` — проти його підпису Sigstore:
рядок `cosign verify-blob` для цього тега є в нотатках релізу; сертифікат
називає release-workflow цього репозиторію і тег, і ніякого ключа підпису,
який можна було б загубити, ніде немає. `gh attestation verify <файл>
--repo click0/zvolrescue` перевіряє походження збірки будь-якого бінарника.
Передрелізи (`-alpha`, `-beta`) перевірено лише
на userland-пулах OpenZFS; що саме покриває кожен, описано в
[CHANGELOG.md](CHANGELOG.md).

## Збірка

```sh
cargo build --release          # бінарник у target/release/zvolrescue
cargo test
cargo clippy --all-targets -- -D warnings
```

Rust stable (`lang/rust` з портів FreeBSD або `rustup`). C-toolchain і
системні бібліотеки не потрібні: увесь стек декодування — чистий Rust.

Щоб `git push` спершу ганяв ті самі `cargo fmt --check` і `clippy`, що й
CI, і не пушив, коли хоч одне падає (`git push --no-verify` пропускає це
один раз), увімкніть хуки репозиторію, один раз на клон:

```sh
git config core.hooksPath .githooks
```

## Платформи

FreeBSD 15.x — ціль першого класу; 14.x — за остаточним принципом (вона
збирається й проходить тести, але невдача там не тримає релізу, а
опублікований бінарник для FreeBSD — це бінарник для 15.x; на 14.x —
`pkg install rust && cargo build --release`). 13.x вийшла з підтримки і
прибрана. Linux — підтримувана платформа
збірки та тестування. macOS — best-effort.

## Участь

Проєкт на етапі специфікації. Найкорисніше зараз — рецензії
[docs/SPEC.uk.md](docs/SPEC.uk.md), особливо відкритих питань у §12, та
реальні сценарії відновлення, які має покрити тестовий набір на
fixture-пулах.


## Ліцензія

BSD 3-Clause. Див. [LICENSE](LICENSE).
Порт Edon-R у `crates/edonr/` зберігає свою оригінальну ліцензію CDDL.

## Автор

Владислав В. Продан — [support.od.ua](https://support.od.ua/)
