// Снимки интерфейса для README, сайта и справки — на ВЫДУМАННЫХ данных.
//
// Окно рисуется целиком, как в main.dart (App: плашка, рельс, шапка,
// панель), но служба поддельная от начала до конца:
//   * DaemonClient.fake отвечает на каждый запрос из демо-набора ниже —
//     ни один запрос не открывает сокет, даже `DaemonClient()`, созданный
//     прямо в экране, а не в модели;
//   * AgentBin.fake не даёт запустить бинарь агента (готовность и прочее);
//   * настройки — подкласс с пустым save(): настоящий app-settings.json
//     не читается и не пишется.
// Первая проверка файла убеждается, что живая служба недостижима вовсе.
//
// В кадре нет ничего настоящего: имена — Анна Смирнова и Иван Петров
// (Anna Smith, John Doe), адреса — example.com/.org/.example и
// документационные сети 192.0.2.x, 198.51.100.x, 203.0.113.x, 10.0.0.x,
// серийники ключей — 12345678 и 87654321.
//
// Запуск: `XFLOAT_SHOTS=1 flutter test test/marketing_shots_test.dart`
// кладёт PNG в build/marketing/ (окно предельной ширины kMaxWidth×800 и 420×760, pixelRatio 2 — ровно как настоящее окно, без пустой полосы справа).
// Без флага файл только проверяет, что экраны рисуются без переполнений.
import 'dart:async';
import 'dart:io';
import 'dart:ui' as ui;

import 'package:material_ui/material_ui.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/window_modes.dart' show kMaxWidth;
import 'package:xfloat/app_model.dart';
import 'package:xfloat/daemon/agent_bin.dart';
import 'package:xfloat/daemon/client.dart';
import 'package:xfloat/i18n.dart';
import 'package:xfloat/main.dart';
import 'package:xfloat/models.dart';
import 'package:xfloat/screens/set_pane.dart' show setPanePage;
import 'package:xfloat/screens/pw_change.dart' show pwChangeSheet;
import 'package:xfloat/screens/record_form.dart' show openRecordForm;
import 'package:xfloat/widgets/kit.dart' show openCard, recCardKey;
import 'package:xfloat/widgets/ui.dart' show Sw;
import 'package:xfloat/tabs.dart';
import 'package:xfloat/theme.dart';

final _out = Platform.environment['XFLOAT_SHOTS_OUT'] ?? 'build/marketing';
/// Ширина кадра для анимаций README: уже окна, чтобы не было пустого поля.
final _shotW = double.tryParse(Platform.environment['XFLOAT_SHOTS_W'] ?? '');
final _shotH = double.tryParse(Platform.environment['XFLOAT_SHOTS_H'] ?? '');

int _now() => DateTime.now().millisecondsSinceEpoch ~/ 1000;
int _ago({int days = 0, int hours = 0, int mins = 0}) =>
    _now() - days * 86400 - hours * 3600 - mins * 60;

/// Строка на двух языках: демо-набор целиком следует за `uiLang`.
String _l(String ru, String en) => uiLang == 'en' ? en : ru;

final _changes = Platform.environment['XFLOAT_CHANGES'] == '1';

/// Сцена текущего снимка (см. _Shot.scene): свои демо-данные только ей,
/// остальные кадры их не видят. Ставится до первой отрисовки.
var _scene = '';

/// Запрос доступа от агента — отдаётся статусом только в сцене «ai».
Map<String, dynamic>? _aiAsk;

Map<String, dynamic> _acc(String id, String kind, String user, {String label = '', String tier = 'norm',
        int changeBy = 0, List<String> used = const [], String check = '', String note = '',
        bool checkable = false, List<String> auth = const ['pass']}) =>
    {
      'id': id, 'kind': kind, 'auth': auth, 'username': user, 'addr': '', 'tier': tier,
      'label': label, 'set': true, 'changed': _ago(days: 30), 'change_by': changeBy,
      'due_at': changeBy, 'rotate_days': 0, 'used_in': used, 'checkable': checkable,
      'check': check.isEmpty ? null : {'state': check, 'at': _ago(hours: 2), 'note': note},
    };

List<Map<String, dynamic>> _changeRecords() => [
      {
        ..._rec('Cloudflare', 'web', 'norm', _ownerMail, _fWorkSrv, ['pass', 'totp', 'token'],
            addr: 'https://dash.cloudflare.com', desc: _l('кабинет и токены API', 'dashboard and API tokens'),
            changed: _ago(days: 40), used: _ago(mins: 30), totp: true),
        'primary': 'cf-web',
        'creds': [
          _acc('cf-web', 'web', _ownerMail, auth: ['pass', 'totp']),
          _acc('cf-ddns', 'token', 'dns', label: _l('DDNS дома — DNS example.com', 'Home DDNS — DNS example.com'),
              changeBy: _now() + 200 * 86400, checkable: true, check: 'ok',
              used: [_l('домашний сервер: ~/.config/ddns/cloudflare.json', 'home server: ~/.config/ddns/cloudflare.json')]),
          _acc('cf-stats', 'token', '', label: _l('Статистика — только чтение', 'Stats — read only'),
              changeBy: _now() + 9 * 86400, checkable: true, check: 'dead',
              note: _l('Cloudflare не принимает токен', 'Cloudflare does not accept the token'),
              used: [_l('бот сводки', 'summary bot')]),
          _acc('cf-ai', 'token', '', label: _l('Управление для ИИ', 'Management for AI'), tier: 'crit',
              changeBy: _now() + 364 * 86400, checkable: true),
        ],
      },
      {
        ..._rec(_l('Ноутбук Анны', 'Anna\'s laptop'), 'srv', 'norm', 'anna', _fHomeSrv, ['pass'],
            desc: _l('всё по ноутбуку', 'everything about the laptop'), changed: _ago(days: 90), used: _ago(mins: 1)),
        'primary': 'nb-os',
        'creds': [
          _acc('nb-os', 'web', 'anna', label: _l('вход в систему', 'OS login')),
          _acc('nb-bios', 'other', '', label: 'BIOS'),
          _acc('nb-disk', 'other', '', label: _l('ключ шифрования диска', 'disk encryption key'), tier: 'crit'),
        ],
      },
    ];

/// Сцена «токены»: ещё один сервис с живым токеном — чтобы рядом стояли
/// все три состояния: работает, не работает, не проверялся.
List<Map<String, dynamic>> _tokenRecords() => [
      if (!_changes) ..._changeRecords(),
      {
        ..._rec(_l('Рассылки', 'Mailing service'), 'web', 'norm', _ownerMail, _fWorkCode, ['pass', 'token'],
            addr: 'https://mailer.example', desc: _l('письма с сайта', 'website mail'),
            changed: _ago(days: 20), used: _ago(hours: 2)),
        'primary': 'ml-web',
        'creds': [
          _acc('ml-web', 'web', _ownerMail),
          _acc('ml-api', 'token', '', label: _l('Отправка писем сайта', 'Website mail sending'),
              changeBy: _now() + 120 * 86400, checkable: true, check: 'ok',
              used: [_l('сайт: .env MAILER_KEY', 'website: .env MAILER_KEY')]),
        ],
      },
      {
        ..._rec(_l('Реестр образов', 'Container registry'), 'web', 'norm', 'anna-dev', _fWorkCode, ['pass', 'token'],
            addr: 'https://registry.example.com', desc: _l('образы сервисов', 'service images'),
            changed: _ago(days: 15), used: _ago(hours: 5)),
        'primary': 'rg-web',
        'creds': [
          _acc('rg-web', 'web', 'anna-dev'),
          _acc('rg-push', 'token', 'ci', label: _l('Публикация из CI', 'Publishing from CI'),
              changeBy: _now() + 75 * 86400, checkable: true, check: 'ok',
              used: [_l('сервер сборки: секрет раннера', 'build server: runner secret')]),
          _acc('rg-pull', 'token', 'deploy', label: _l('Чтение для серверов', 'Read access for servers'),
              changeBy: _now() + 160 * 86400, checkable: true),
        ],
      },
    ];

/// Сцена «коллега»: у серверов — SSH-входы, на них и выдаётся личный доступ.
Map<String, dynamic> _withSsh(Map<String, dynamic> r, String id, String user, String host) =>
    _scene != 'colleague'
        ? r
        : {
            ...r,
            'primary': id,
            'creds': [
              {..._acc(id, 'ssh', user, auth: const ['ssh']), 'addr': host},
            ],
          };

// ── демо-набор ────────────────────────────────────────────────────────

String get _owner => _l('Анна Смирнова', 'Anna Smith');
String get _ownerLogin => _l('anna.smirnova', 'anna.smith');
const _ownerMail = 'anna@example.com';
String get _colleague => _l('Иван Петров', 'John Doe');

const _agent = 'Claude Code';
const _serial = '12345678';
const _backup = '87654321';

String get _fHomeSrv => _l('Дом/Сервера', 'Home/Servers');
String get _fHomeNet => _l('Дом/Сеть', 'Home/Network');
String get _fWorkCode => _l('Работа/Код', 'Work/Code');
String get _fWorkOffice => _l('Работа/Офис', 'Work/Office');
String get _fWorkSrv => _l('Работа/Сервера', 'Work/Servers');
String get _fPersonal => _l('Личное', 'Personal');
String get _fMoney => _l('Личное/Финансы', 'Personal/Finance');
String get _fDocs => _l('Личное/Документы', 'Personal/Documents');
String get _fFamily => _l('Личное/Семья', 'Personal/Family');
String get _fShop => _l('Личное/Покупки', 'Personal/Shopping');

String get _recGithub => 'GitHub';
String get _recBank => _l('Мой банк', 'My Bank');
String get _recProxmox => _l('Proxmox — дом', 'Proxmox — home');

Map<String, dynamic> _rec(String name, String cat, String tier, String user, String tag,
        List<String> auth,
        {String addr = '',
        String desc = '',
        int changed = 0,
        int used = 0,
        bool totp = false,
        bool passkey = false,
        int verified = 0,
        String note = ''}) =>
    {
      'name': name, 'category': cat, 'tier': tier, 'username': user, 'tag': tag,
      'auth': auth, 'addr': addr, 'desc': desc, 'changed': changed, 'used': used,
      'totp': totp, 'passkey': passkey, 'verified': verified, 'note': note, 'set': true,
    };

List<Map<String, dynamic>> _recordsJson() => [
      _rec(_recGithub, 'web', 'crit', 'anna-dev', _fWorkCode, ['pass', 'totp', 'passkey'],
          addr: 'https://github.example', desc: _l('репозитории и CI', 'repositories and CI'),
          changed: _ago(days: 41), used: _ago(mins: 12), totp: true, passkey: true, verified: _ago(days: 12),
          note: _l('резервные коды — в карточке «Документы»', 'backup codes are in the Documents card')),
      _rec('Google', 'web', 'norm', _ownerMail, _fPersonal, ['pass', 'totp'],
          addr: 'https://accounts.google.example', desc: _l('почта, диск, календарь', 'mail, drive, calendar'),
          changed: _ago(days: 95), used: 0, totp: true, verified: _ago(days: 30)),
      // Обычная жизнь, не только серверы: банк, покупки, семья, кино —
      // чтобы с первого экрана было видно, что это и для простых людей.
      _rec(_recBank, 'biz', 'crit', _ownerLogin, _fMoney, ['pass', 'totp'],
          addr: 'https://bank.example.com', desc: _l('интернет-банк и карты', 'online banking and cards'),
          changed: _ago(days: 20), used: _ago(mins: 5), totp: true, verified: _ago(days: 20)),
      _rec(_l('Маркетплейс', 'Online store'), 'web', 'norm', _ownerMail, _fShop, ['pass', 'passkey'],
          addr: 'https://shop.example', desc: _l('заказы и доставка', 'orders and delivery'),
          changed: _ago(days: 64), used: _ago(mins: 40), passkey: true, verified: _ago(days: 9)),
      _rec(_l('Семейное облако', 'Family cloud'), 'web', 'norm', _ownerMail, _fFamily, ['pass', 'totp'],
          addr: 'https://cloud.example', desc: _l('фото детей, общий календарь', 'kids photos, shared calendar'),
          changed: _ago(days: 37), used: _ago(days: 1), totp: true),
      _rec(_l('Онлайн-кинотеатр', 'Streaming'), 'web', 'norm', _ownerMail, _fFamily, ['pass'],
          addr: 'https://tv.example', desc: _l('семейная подписка', 'family plan'),
          changed: _ago(days: 180), used: _ago(days: 2)),
      _rec(_l('Мобильный оператор', 'Mobile carrier'), 'biz', 'norm', _ownerLogin, _fPersonal, ['pass'],
          addr: 'https://my.mobile.example', desc: _l('тариф и счёт', 'plan and bills'),
          changed: _ago(days: 300), used: 0),
      _withSsh(_rec(_recProxmox, 'srv', 'crit', 'root', _fHomeSrv, ['pass', 'ssh'],
          addr: 'https://10.0.0.10:8006', desc: _l('гипервизор', 'hypervisor'),
          changed: _ago(days: 60), used: 0, verified: _ago(days: 5)), 'pve-ssh', 'root', '10.0.0.10'),
      _rec(_l('Роутер', 'Router'), 'net', 'norm', 'admin', _fHomeNet, ['pass'],
          addr: '10.0.0.1', desc: _l('шлюз и DHCP', 'gateway and DHCP'), changed: _ago(days: 210), used: 0),
      _withSsh(_rec('NAS', 'srv', 'norm', 'anna', _fHomeSrv, ['pass', 'ssh'],
          addr: '10.0.0.20', desc: _l('фото и бэкапы', 'photos and backups'),
          changed: _ago(days: 33), used: 0, verified: _ago(days: 33)), 'nas-ssh', 'anna', '10.0.0.20'),
      _rec(_l('VPN — офис', 'VPN — office'), 'net', 'crit', _l('a.smirnova', 'a.smith'), _fWorkOffice, ['pass', 'cert'],
          addr: 'vpn.example.com', desc: _l('удалённый доступ', 'remote access'),
          changed: _ago(days: 14), used: 0, verified: _ago(days: 14)),
      _rec(_l('Почта — $_ownerMail', 'Mail — $_ownerMail'), 'mail', 'norm', _ownerMail, _fPersonal,
          ['pass'], addr: 'mail.example.com', desc: _l('IMAP и SMTP', 'IMAP and SMTP'),
          changed: _ago(days: 70), used: 0),
      _withSsh(_rec(_l('Сервер сборки', 'Build server'), 'srv', 'norm', 'deploy', _fWorkSrv, ['ssh'],
          addr: '203.0.113.15', desc: _l('раннер CI', 'CI runner'), changed: _ago(days: 8), used: _ago(hours: 3),
          verified: _ago(days: 2)), 'bs-ssh', 'deploy', '203.0.113.15'),
      _rec(_l('PostgreSQL — прод', 'PostgreSQL — prod'), 'db', 'crit', 'app_rw', _fWorkSrv, ['pass'],
          addr: '198.51.100.20:5432', desc: _l('основная база', 'main database'),
          changed: _ago(days: 45), used: 0),
      _rec(_l('Wi-Fi гостевой', 'Guest Wi-Fi'), 'net', 'norm', '', _fHomeNet, ['pass'],
          desc: _l('для гостей', 'for visitors'), changed: _ago(days: 120), used: 0),
      _rec(_l('Госпортал', 'Gov portal'), 'biz', 'crit', _ownerLogin, _fDocs, ['pass', 'totp'],
          addr: 'https://gov.example', desc: _l('налоги и документы', 'taxes and documents'),
          changed: _ago(days: 25), used: 0, totp: true),
      _rec(_l('Таск-трекер', 'Issue tracker'), 'web', 'norm', _ownerMail, _fWorkCode, ['pass', 'passkey'],
          addr: 'https://tracker.example.com', desc: _l('задачи команды', 'team tasks'),
          changed: _ago(days: 3), used: _ago(hours: 1), passkey: true),
      _withSsh(_rec(_l('Мониторинг', 'Monitoring'), 'srv', 'norm', 'admin', _fWorkSrv, ['pass', 'ssh'],
          addr: '192.0.2.44:2222', desc: _l('метрики и алерты', 'metrics and alerts'),
          changed: _ago(days: 90)), 'mon-ssh', 'admin', '192.0.2.44:2222'),
      _rec('DNS API', 'web', 'norm', 'api', _fWorkSrv, ['token'],
          addr: 'https://api.example.net', desc: _l('токен для автоматизации', 'automation token'),
          changed: _ago(days: 150), used: 0),
      {..._rec('claude-oauth', 'srv', 'crit', '', _fWorkCode, ['token'],
          desc: _l('токен Claude Code', 'Claude Code token'), changed: _ago(days: 10)),
        'service': true},
      if (_changes) ..._changeRecords(),
      if (_scene == 'tokens') ..._tokenRecords(),
    ];

Map<String, dynamic> _statusJson() => {
      'ok': true, 'state': 'unlocked', 'present': true,
      'records': _recordsJson().length,
      'serial': _serial, 'fw': '5.7.1', 'ssh': true, 'device': 'yubikey',
      'readers': 2, 'recovery': true,
      'ports': {'yubikeys': 2, 'rutokens': 0},
      'presence': {'touch': true, 'touch_on': true, 'proof': 'touch', 'second_channel': true, 'totp': false},
      'wrap': {'curve': 'P-384', 'ceiling': 'P-384', 'bits': 384, 'at_ceiling': true},
      'sync': {'on': true, 'ok_at': _ago(mins: 4), 'unsent_secs': 0},
      'ai_request': ?_aiAsk,
    };

List<Map<String, dynamic>> _servers() {
  final at = (_now() - 3 * 60) * 1000;
  return [
    {'host': '10.0.0.10', 'user': 'root', 'port': 22, 'deployed': true, 'hardened': true,
      'probedAt': at, 'access': 'ok'},
    {'host': '10.0.0.20', 'user': 'anna', 'port': 22, 'deployed': true, 'probedAt': at, 'access': 'ok'},
    {'host': '203.0.113.15', 'user': 'deploy', 'port': 22, 'deployed': true, 'hardened': true,
      'probedAt': at, 'access': 'ok'},
    {'host': '10.0.0.1', 'user': 'admin', 'port': 22, 'probedAt': at, 'access': 'pw_bad'},
    {'host': '192.0.2.44', 'user': 'admin', 'port': 2222, 'deployed': true, 'probedAt': at,
      'access': 'key_bad'},
  ];
}

Map<String, dynamic> _grant() => {
      'agent': _agent, 'who': _agent, 'active': true, 'until': _now() + 3 * 3600 + 1200,
      'scope': {'kind': 'tags', 'values': [_fWorkSrv, _fWorkCode]},
      'reveal': false, 'edit': true, 'crit': true,
      'tg': [_l('Команда · дежурные', 'Team · on call')], 'mail': ['work/INBOX'],
    };

Map<String, dynamic> _registry() => {
      'ok': true,
      'grants': [_grant()],
      'history': [
        {'ts': _ago(mins: 3), 'ev': 'ai_use', 'agent': _agent, 'ok': true, 'who': 'ai', 'client': 'ai:$_agent',
          'detail': _l('ssh deploy@203.0.113.15 — перезапуск раннера', 'ssh deploy@203.0.113.15 — runner restart')},
        {'ts': _ago(mins: 18), 'ev': 'ai_grant', 'agent': _agent, 'ok': true, 'who': 'app', 'client': 'app',
          'detail': _l('240 мин; теги: $_fWorkSrv, $_fWorkCode; правка; одно касание',
              '240 min; tags: $_fWorkSrv, $_fWorkCode; edit; one touch')},
        {'ts': _ago(mins: 19), 'ev': 'ai_request', 'agent': _agent, 'ok': true, 'who': 'ai',
          'client': 'ai:$_agent', 'detail': _l('выкатить новую версию сервиса', 'roll out the new service version')},
        {'ts': _ago(days: 1, hours: 2), 'ev': 'ai_grant', 'agent': _agent, 'ok': true, 'who': 'app',
          'client': 'app', 'detail': _l('60 мин; теги: $_fHomeSrv; правка', '60 min; tags: $_fHomeSrv; edit')},
        {'ts': _ago(days: 1, hours: 2, mins: 1), 'ev': 'ai_request', 'agent': _agent, 'ok': true, 'who': 'ai',
          'client': 'ai:$_agent', 'detail': _l('настроить бэкапы NAS', 'set up NAS backups')},
      ],
      'ssh_keys': [
        {'ts': _ago(mins: 15), 'ev': 'key_grant', 'target': 'deploy@203.0.113.15', 'agent': _agent, 'ok': true},
        {'ts': _ago(mins: 16), 'ev': 'key_grant', 'target': 'admin@192.0.2.44', 'agent': _agent, 'ok': true},
      ],
      'roles': {_agent: _l('DevOps-помощник', 'DevOps assistant')},
    };

Map<String, dynamic> _ev(int ts, String said, String who, {String target = '', String detail = '',
        bool ok = true, String ev = 'ai_use'}) =>
    {'ts': ts, 'ev': ev, 'said': said, 'who': who, 'client': who == 'ai' ? 'ai:$_agent' : who,
      'target': target, 'detail': detail, 'ok': ok};

List<Map<String, dynamic>> _audit() => [
      _ev(_ago(mins: 3), _l('SSH-вход', 'SSH login'), 'ai', target: 'deploy@203.0.113.15',
          detail: _l('перезапуск раннера', 'runner restart')),
      _ev(_ago(mins: 6), _l('Выдача', 'Read'), 'ai', target: _l('Сервер сборки', 'Build server')),
      _ev(_ago(mins: 9), _l('Отказ', 'Denied'), 'ai', target: _recBank,
          detail: _l('вне выданных папок', 'outside the granted folders'), ok: false),
      _ev(_ago(mins: 11), _l('Касание', 'Touch'), 'ai', target: _l('PostgreSQL — прод', 'PostgreSQL — prod'),
          detail: _l('миграция схемы, подтверждено ключом', 'schema migration, confirmed on the key')),
      _ev(_ago(mins: 15), _l('Ключ SSH', 'SSH key'), 'ai', target: 'deploy@203.0.113.15', ev: 'key_grant'),
      _ev(_ago(mins: 18), _l('Выдан доступ', 'Granted'), 'app', ev: 'ai_grant',
          detail: _l('240 мин; папки: $_fWorkSrv, $_fWorkCode', '240 min; folders: $_fWorkSrv, $_fWorkCode')),
      _ev(_ago(mins: 19), _l('Запрос', 'Request'), 'ai', ev: 'ai_request',
          detail: _l('выкатить новую версию сервиса', 'roll out the new service version')),
      _ev(_ago(days: 1, hours: 2), _l('Отозван', 'Revoked'), 'app', ev: 'ai_revoke'),
    ];

Map<String, dynamic> _tgAccounts() => {
      'ok': true, 'installed': true, 'keys': true,
      'accounts': [
        {'account': 'main', 'title': '', 'kind': 'user', 'state': 'ready',
          'me': {'name': _owner, 'username': 'anna_demo', 'phone_masked': '+1 555 ••• ••00'}},
      ],
      'bots': [
        {'account': 'notify', 'kind': 'bot', 'notify': true, 'state': 'ready',
          'username': 'xfloat_demo_bot', 'title': _l('Уведомления', 'Notifications')},
        {'account': 'helper_bot', 'kind': 'bot', 'state': 'ready', 'username': 'team_helper_bot',
          'title': _l('Помощник команды', 'Team helper'), 'chats': 3},
      ],
    };

List<Map<String, dynamic>> _mail() => [
      {'id': 'home', 'title': _l('Личная', 'Personal'), 'email': _ownerMail, 'imap_host': 'imap.example.com'},
      {'id': 'work', 'title': _l('Рабочая', 'Work'), 'email': _l('a.smirnova@example.org', 'a.smith@example.org'),
        'imap_host': 'mail.example.org'},
    ];

Map<String, dynamic> _google() => {
      'ok': true,
      'clients': [{'record': 'Google OAuth · xfloat-demo', 'project': 'xfloat-demo', 'in_vault': true}],
      'accounts': [
        {'email': _ownerMail, 'services': ['gmail', 'drive', 'calendar'], 'filters': true, 'crit': false},
      ],
    };

Map<String, dynamic> _backupTargets() => {
      'ok': true,
      'cards': [
        {'serial': _serial, 'fw': '5.7.1', 'has_vault': true, 'current': true, 'pin_retries': 3,
          'factory': false, 'slot_vault': true, 'slot_ssh': true, 'curve': 'P-384', 'bits': 384,
          'at_ceiling': true},
        {'serial': _backup, 'fw': '5.7.1', 'has_vault': true, 'current': false, 'factory': false,
          'slot_vault': true, 'slot_ssh': true, 'synced': _ago(days: 2), 'stale': false,
          'curve': 'P-384', 'bits': 384, 'at_ceiling': true},
      ],
      'known': [
        {'serial': _backup, 'synced': _ago(days: 2), 'stale': false},
      ],
      'tokens': const [],
      'others': const [],
    };

Map<String, dynamic> _step(String id, String title, String why, String level, String state,
        [String detail = '']) =>
    {'id': id, 'title': title, 'why': why, 'level': level, 'state': state, 'detail': detail,
      'manual': const [], 'acts': const []};

Map<String, dynamic> _readiness() => {
      'ok': true,
      'ready': true,
      'steps': [
        _step('daemon', _l('Служба xFloat', 'xFloat service'),
            _l('держит Vault открытым, отдаёт пароли браузеру и ssh', 'keeps the vault open, serves the browser and ssh'),
            'must', 'ok', _l('запущена, автозапуск включён', 'running, starts at login')),
        _step('key', _l('Ключ подключён', 'Key connected'),
            _l('Vault целиком живёт на ключе', 'the whole vault lives on the key'), 'must', 'ok',
            'YubiKey · $_serial · 5.7.1'),
        _step('vault', _l('Vault на ключе', 'Vault on the key'),
            _l('секреты лежат зашифрованными, открыть их может только ключ',
                'secrets are stored encrypted; only the key can open them'),
            'must', 'ok', _l('${_recordsJson().length} записей', '${_recordsJson().length} records')),
        _step('creds', _l('Свои PIN, PUK и ключ управления', 'Your own PIN, PUK and management key'),
            _l('заводские коды известны всем', 'factory codes are known to everyone'), 'must', 'ok',
            _l('заводских кодов нет', 'no factory codes left')),
        _step('presence', _l('Чем доказывается, что вы здесь', 'How your presence is proven'),
            _l('критичное открывается только при вас', 'critical records open only with you present'),
            'must', 'ok', _l('касание ключа', 'key touch')),
        _step('wrap', _l('Стойкость защиты Vault', 'Strength of the vault protection'),
            _l('ключ Vault закрыт по максимуму железки', 'the vault key uses the strongest option of the device'),
            'should', 'ok', 'ECC P-384'),
        _step('touch', _l('Касание на критичной записи', 'Touch on a critical record'),
            _l('вредонос не коснётся ключа за вас', 'malware cannot touch the key for you'), 'should', 'ok'),
        _step('recovery', _l('Резервный код', 'Recovery code'),
            _l('вернёт Vault, даже если пропадут оба ключа', 'brings the vault back even if both keys are lost'),
            'should', 'ok', _l('проверен 12 дней назад', 'checked 12 days ago')),
        _step('backup', _l('Резервный ключ', 'Backup key'),
            _l('потеря основного перестаёт быть катастрофой', 'losing the main key is no longer a disaster'),
            'should', 'ok', _l('$_backup · сведён 2 дня назад', '$_backup · synced 2 days ago')),
        _step('server_access', _l('Доступ к серверам', 'Server access'),
            _l('устаревший пароль лучше найти заранее', 'better to find a stale password before an outage'),
            'should', 'warn', _l('2 из 5: пароль не подходит, ключ не принят', '2 of 5: password rejected, key not accepted')),
        _step('update', _l('Обновление xFloat', 'xFloat update'),
            _l('в новых версиях закрываются дыры', 'new versions close holes'), 'should', 'ok',
            _l('последняя версия', 'up to date')),
        _step('ssh', _l('Ключ SSH на ключе', 'SSH key on the card'),
            _l('вход на серверы без файла-ключа на диске', 'server login with no key file on disk'),
            'option', 'ok'),
        if (!_changes)
          _step('browser', _l('Пароли в браузере', 'Passwords in the browser'),
              _l('автозаполнение прямо с ключа', 'autofill straight from the key'), 'option', 'ok'),
        if (_changes) ...[
          _step('browser_chrome', _l('Пароли в Chrome', 'Passwords in Chrome'),
              _l('подстановка логина и пароля на страницу', 'filling the login and password into a page'),
              'option', 'ok', _l('работает · расширение 0.4.7', 'working · extension 0.4.7')),
          {
            ..._step('browser_firefox', _l('Пароли в Firefox', 'Passwords in Firefox'),
                _l('подстановка логина и пароля на страницу', 'filling the login and password into a page'),
                'option', 'todo',
                _l('стоит расширение 0.4.5, в xFloat уже 0.4.7 — обновите', 'extension 0.4.5 is installed, xFloat already has 0.4.7 — update it')),
            'manual': [_l('Кнопка ниже откроет новый подписанный файл — нажмите «Обновить» и перезапустите Firefox.',
                'The button below opens the new signed file — press “Update” and restart Firefox.')],
            'acts': [
              {'label': _l('Обновить расширение', 'Update the extension'), 'kind': 'app_url', 'arg': 'Firefox|file:///x.xpi'},
              {'label': _l('Открыть Firefox', 'Open Firefox'), 'kind': 'app_url', 'arg': 'Firefox|about:debugging'},
            ],
          },
          _step('browser_safari', _l('Пароли в Safari', 'Passwords in Safari'),
              _l('подстановка логина и пароля на страницу', 'filling the login and password into a page'),
              'option', 'todo', _l('не подключён к xFloat', 'not connected to xFloat')),
          {
            ..._step('tokdead:cf-stats', _l('Токен не работает', 'A token does not work'),
                _l('сервис его не принимает — всё, что на нём работает, уже стоит',
                    'the service rejects it — whatever runs on it has already stopped'),
                'should', 'todo', _l('«Cloudflare · Статистика — только чтение»: Cloudflare не принимает токен',
                    '“Cloudflare · Stats — read only”: Cloudflare does not accept the token')),
            'acts': [{'label': _l('Открыть API', 'Open API'), 'kind': 'fix', 'arg': 'open_api'}],
          },
        ],
        _step('os_login', _l('Вход в компьютер по ключу', 'Computer login with the key'),
            _l('вставили ключ — вошли', 'insert the key and you are in'), 'option', 'ok'),
      ],
    };

// ── данные сцен 17–23 ─────────────────────────────────────────────────

Map<String, dynamic> _aiAskJson() => {
      'id': 7, 'agent': _agent, 'role': 'DevOps', 'at': _ago(mins: 1),
      'reason': _l('выкатить новую версию сервиса на сервер сборки и проверить логи',
          'roll out the new service version to the build server and check the logs'),
      'peer': {'parent': 'claude', 'pid': 48213, 'cwd': '~/work/shop-api'},
    };

/// Смена пароля на Linux-сервере: служба узнала вид по входу.
Map<String, dynamic> _pwBackends() => {
      'ok': true,
      'targets': [
        {
          'access': '', 'auto': 'linux',
          'ways': {
            'linux': {'ok': true, 'via': _l('по SSH admin@192.0.2.44:2222, через sudo',
                'over SSH admin@192.0.2.44:2222, via sudo')},
          },
        },
      ],
    };

/// «Показать изменения» у NAS: что сделает защита SSH, ничего не трогая.
List<String> _hardenSteps() => [
      _l('• вход паролем сейчас работает (закроется кнопкой «Отключить вход по паролю»)',
          '• password login works now (the “Disable password login” button closes it)'),
      _l('✓ вход по нашему ключу уже работает (id: anna)', '✓ login with our key already works (id: anna)'),
    ];

/// Плейбук защиты SSH с целью NAS — для кадра «Проверить» (сцена 24).
Map<String, dynamic> _pbSsh() => {
      'id': 'ssh-hardening',
      'meta': {
        'name': _l('Защита SSH', 'SSH hardening'),
        'desc': _l('Root входит только по ключу, меньше попыток, короткое окно входа. '
                'Конфиг проверяется до перезапуска sshd, автооткат через 10 минут.',
            'Root signs in with a key only, fewer attempts, a short login window. '
                'The config is checked before sshd restarts, auto-rollback in 10 minutes.'),
        'targets': [
          {'host': '10.0.0.20', 'user': 'anna', 'port': 22},
        ],
        'schedule': 'manual',
      },
    };

/// Хвост холостого прогона (ansible --check --diff): что поменялось бы.
String _pbTail() => [
      'TASK [${_l('Бэкап sshd_config', 'Back up sshd_config')}] ***',
      'changed: [10.0.0.20]',
      'TASK [${_l('наш файл настроек sshd (00-xfloat.conf)', 'our sshd settings file (00-xfloat.conf)')}] ***',
      '--- before: /etc/ssh/sshd_config.d/00-xfloat.conf',
      '+++ after',
      '+PermitRootLogin prohibit-password',
      '+LoginGraceTime 30',
      '+MaxAuthTries 4',
      'changed: [10.0.0.20]',
      'TASK [${_l('Автооткат конфига через 10 минут', 'Config auto-rollback in 10 minutes')}] ***',
      'changed: [10.0.0.20]',
      'TASK [${_l('Применить конфиг sshd (текущая сессия не рвётся)', 'Apply the sshd config (the current session stays)')}] ***',
      'changed: [10.0.0.20]',
      '',
      'PLAY RECAP ***',
      '10.0.0.20 : ok=8  changed=4  unreachable=0  failed=0  skipped=2',
    ].join('\n');

/// «Проверить доступ»: три сервера пускают, у двух записанное устарело.
List<Map<String, dynamic>> _accessCheck() => [
      for (final (host, user, port, verdict, key, pw) in const [
        ('10.0.0.10', 'root', 22, 'ok', 'ok', 'closed'),
        ('10.0.0.20', 'anna', 22, 'ok', 'ok', 'ok'),
        ('203.0.113.15', 'deploy', 22, 'ok', 'ok', 'closed'),
        ('10.0.0.1', 'admin', 22, 'pw_bad', 'none', 'bad'),
        ('192.0.2.44', 'admin', 2222, 'key_bad', 'bad', 'ok'),
      ])
        {'host': host, 'user': user, 'port': port, 'verdict': verdict, 'key': key, 'password': pw,
          'note': ''},
    ];

/// Коллега в «Людях»: ему уже передан сервер сборки.
Map<String, dynamic> _people() => {
      'ok': true,
      'people': [
        {'id': 'p-john', 'name': _colleague, 'position': _l('DevOps-инженер', 'DevOps engineer'),
          'email': _l('ivan@example.com', 'john@example.com'), 'telegram': {'title': _colleague}},
      ],
      'shares': [
        {'person': 'p-john', 'name': _colleague, 'ts': _ago(days: 2), 'status': 'sent',
          'records': [_l('Сервер сборки', 'Build server')], 'file_kind': 'tg', 'phrase_kind': 'mail'},
      ],
    };

/// Личный ключ коллеги уже стоит на сервере сборки.
List<Map<String, dynamic>> _personGrants() => [
      {'person': 'p-john', 'record': '${_l('Сервер сборки', 'Build server')}#bs-ssh',
        'login': _l('ivan', 'john'), 'host': '203.0.113.15', 'port': 22},
    ];

/// Каких запросов демо-набор не знает — чтобы дописать, если экран
/// попросит что-то новое (печатается в конце).
final _unknown = <String>{};

/// Сколько раз кто-то пробовал выйти мимо подмены. Должно остаться 0.
var _leaks = 0;

Future<Map<String, dynamic>> _answer(Map<String, dynamic> req) async {
  final a = '${req['action']}';
  switch (a) {
    case 'status':
      return _statusJson();
    case 'list':
      return {'ok': true, 'records': _recordsJson()};
    case 'reminders':
      return {'ok': true, 'notify': true, 'items': const []};
    case 'policy':
      return {'ok': true, 'autolock': true, 'lock_on_removal': true, 'idle_min': 10, 'notify': true};
    case 'playbooks':
      return {
        'ok': true,
        'playbooks': [
          if (_scene == 'playbook') _pbSsh() else {'id': 'ssh-hardening', 'meta': {'name': 'SSH'}},
          // Применены на NAS — видно в его карточке (сцена 19). Имена без
          // перевода: список сценариев окно кэширует на весь прогон.
          {'id': 'firewall', 'meta': {'name': 'UFW'}, 'applied': true, 'hosts': ['10.0.0.20']},
          {'id': 'restic-backup', 'meta': {'name': 'Restic'}, 'applied': true, 'hosts': ['10.0.0.20']},
        ],
      };
    case 'access_registry':
      return _registry();
    case 'tg_accounts':
      return _tgAccounts();
    case 'mail_accounts':
      return {'ok': true, 'accounts': _mail()};
    case 'google_status':
      return _google();
    case 'backup_targets':
      return _backupTargets();
    case 'passkeys_info':
      return {'ok': true, 'rk': true, 'pin_set': true, 'count': 4};
    case 'sync_conflicts':
      return {'ok': true, 'conflicts': const []};
    case 'readiness':
      return _readiness();
    case 'people_list':
      if (_scene == 'colleague') return _people();
      return {'ok': true, 'people': const [], 'shares': const []};
    case 'people_access':
      if (_scene == 'colleague') return {'ok': true, 'grants': _personGrants()};
      return {'ok': true, 'grants': const []};
    case 'access_check' when _scene == 'check':
      return {'ok': true, 'results': _accessCheck()};
    case 'pw_backend_info' when _scene == 'pw':
      return _pwBackends();
    case 'get' when _scene == 'preview':
      // Пароль сервера для просмотра: выдуманный, в кадр не попадает.
      return {'ok': true, 'value': 'demo-only'};
    case 'harden_preview' when _scene == 'preview':
      return {'ok': true, 'steps': _hardenSteps()};
    case 'playbook_run' when _scene == 'playbook':
      // Холостой прогон: сервер не тронут, в хвосте — что поменялось бы.
      return {'ok': true, 'run_ok': true, 'tail': _pbTail()};
    case 'ai_request_dismiss':
      return {'ok': true};
    case 'pw_change_server' when _scene == 'pw':
      // Служба сменила пароль, вошла новым и только потом закрепила.
      return {'ok': true, 'verified': true};
    case 'tg_chats':
      return {
        'ok': true,
        'chats': [
          {'id': 1, 'title': _l('Команда · дежурные', 'Team · on call'), 'kind': 'group', 'unread': 2},
          {'id': 2, 'title': _colleague, 'kind': 'private', 'unread': 0},
        ],
      };
    case 'git_sync_config':
      return {'ok': true, 'url': 'https://git.example.com/anna/xfloat-sync.git',
        'token_record': 'git-sync-token', 'auto': true, 'settings': true};
    case 'audit':
      return {'ok': true, 'events': _audit()};
  }
  _unknown.add(a);
  return {'ok': false, 'error': 'demo'};
}

// ── модель и настройки ────────────────────────────────────────────────

class _DemoSettings extends AppSettings {
  /// Настоящий файл настроек не трогаем ни при каких нажатиях.
  @override
  void save() {}
}

class _DemoModel extends AppModel {
  _DemoModel() {
    status = DaemonStatus.from(_statusJson());
    records = [for (final r in _recordsJson()) VaultRecord.from(r)];
    autolock = true;
    lockOnRemoval = true;
    notify = true;
    idleMinutes = 10;
    primaryKey = _serial;
    aiGrant = {'grants': [_grant()]};
  }

  /// Сцена «коснитесь ключа» — то, что модель делает при выдаче
  /// критичной записи.
  void waitTouch(String what) {
    awaitingTouch = true;
    touchHidden = false;
    touchWhy = AppModel.whyOf('copy');
    touchWhat = what;
    touchSeconds = 15;
    touchUntil = DateTime.now().add(const Duration(seconds: 12));
    notifyListeners();
  }

  void stopTouch() {
    awaitingTouch = false;
    notifyListeners();
  }
}

_DemoSettings _settings({String theme = 'brass'}) => _DemoSettings()
  ..themeId = theme
  ..lang = uiLang
  ..motion = false
  ..bg = 'dust'
  ..servers = _servers()
  ..favorites = [_recBank, _l('Госпортал', 'Gov portal'), _l('Семейное облако', 'Family cloud'), _l('Маркетплейс', 'Online store'), _recGithub, _recProxmox]
  ..people = {
    _agent: {'role': _l('DevOps-помощник', 'DevOps assistant')},
  };

Future<void> _fonts() async {
  // Шрифты из бандла, как у живого окна; MaterialIcons — значки готовности
  // и сцены касания (Icons.check_rounded и соседи).
  for (final (family, paths) in const [
    ('Golos Text', ['assets/fonts/GolosText.ttf']),
    ('IBM Plex Mono', [
      'assets/fonts/IBMPlexMono-Regular.ttf',
      'assets/fonts/IBMPlexMono-Medium.ttf',
      'assets/fonts/IBMPlexMono-SemiBold.ttf',
    ]),
    ('MaterialIcons', ['fonts/MaterialIcons-Regular.otf']),
  ]) {
    final loader = FontLoader(family);
    for (final path in paths) {
      loader.addFont(rootBundle.load(path).then((d) => ByteData.sublistView(d.buffer.asUint8List())));
    }
    await loader.load();
  }
  // Значки-символы (★ ☆ ✓ ▸ …) живое окно берёт из системных шрифтов, а
  // тестовый движок подставляет вместо них пустые квадраты. Подгружаем
  // системные шрифты символов как запасные — только для отрисовки.
  for (final (family, path) in _symbolFonts) {
    final f = File(path);
    if (!f.existsSync()) continue;
    final loader = FontLoader(family)
      ..addFont(Future.value(ByteData.sublistView(f.readAsBytesSync())));
    await loader.load();
    _fallback.add(family);
  }
}

const _symbolFonts = [
  ('Apple Symbols', '/System/Library/Fonts/Apple Symbols.ttf'),
  ('Arial Unicode MS', '/System/Library/Fonts/Supplemental/Arial Unicode.ttf'),
  ('DejaVu Sans', '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf'),
  ('Noto Sans Symbols 2', '/usr/share/fonts/truetype/noto/NotoSansSymbols2-Regular.ttf'),
];
final _fallback = <String>[];

/// Подставить запасные шрифты символов во ВСЕ абзацы на экране.
///
/// Живое окно берёт недостающие значки (●, ★, ☆…) из системных шрифтов
/// само, а тестовый движок рисует вместо них пустые квадраты. Тема тут не
/// поможет: стили панелей задают семейство явно (ui()/mono()), и запасной
/// список из темы до них не доходит. Поэтому правим уже построенные
/// абзацы прямо перед снимком — приложение и его виджеты не меняются.
void _patchGlyphs(RenderObject node) {
  if (node is RenderParagraph) {
    final patched = _withFallback(node.text);
    if (patched != node.text) node.text = patched;
  }
  node.visitChildren(_patchGlyphs);
}

InlineSpan _withFallback(InlineSpan s) {
  if (s is! TextSpan) return s;
  final st = s.style;
  return TextSpan(
    text: s.text,
    // Только у стилей со своим семейством: стиль без семейства наследует
    // родительский список, и запасной список в нём перебил бы основной.
    style: st?.fontFamily == null ? st : st!.copyWith(fontFamilyFallback: _fallback),
    children: s.children?.map(_withFallback).toList(),
    recognizer: s.recognizer,
    mouseCursor: s.mouseCursor,
    onEnter: s.onEnter,
    onExit: s.onExit,
    semanticsLabel: s.semanticsLabel,
    locale: s.locale,
    spellOut: s.spellOut,
  );
}

/// Что снимаем: имя файла, вкладка, узкий ли вид, тема, подготовка.
class _Shot {
  final String name;
  final int tab;
  final bool narrow;
  final String theme;
  final Future<void> Function(WidgetTester, _DemoModel)? then;
  /// Без «Избранного» — чтобы раскрытая карточка влезла в кадр.
  final bool favs;
  /// Сцена со своими демо-данными (см. `_scene`); пусто — общий набор.
  final String scene;
  /// Уборка после снимка: вернуть то, что экран держит между сценами.
  final Future<void> Function(WidgetTester, _DemoModel)? after;
  const _Shot(this.name, this.tab,
      {this.narrow = false, this.theme = 'brass', this.then, this.favs = true, this.scene = '',
      this.after});
}

void main() {
  final shots = Platform.environment['XFLOAT_SHOTS'] == '1';
  final key = GlobalKey();

  setUpAll(() async {
    TestWidgetsFlutterBinding.ensureInitialized();
    await _fonts();
    if (shots) Directory(_out).createSync(recursive: true);
  });

  tearDownAll(() {
    DaemonClient.fake = null;
    AgentBin.fake = null;
    if (_unknown.isNotEmpty) {
      // ignore: avoid_print
      print('демо-набор не ответил на: ${_unknown.join(', ')}');
    }
  });

  // Сначала — что живая служба недостижима В ПРИНЦИПЕ, без всякой
  // подмены: открыть сокет под `flutter test` нельзя, бинарь не
  // запускается. Только после этого ставим подмену.
  test('живая служба недостижима: сокет не открывается, бинарь не запускается', () async {
    expect(DaemonClient.fake, isNull);
    expect(AgentBin.fake, isNull);
    await expectLater(DaemonClient.open(), throwsA(isA<SocketException>()));
    final r = await DaemonClient().ask({'action': 'status'});
    expect(r['daemon'], 'down', reason: 'запрос не должен был дойти до службы');
    final run = await AgentBin.run(['readiness', '--json']);
    expect(run.ok, isFalse);
    expect(run.err, contains('tests never run'));

    DaemonClient.fake = _answer;
    AgentBin.fake = (args) async {
      _leaks++;
      return const AgentRun(false, '', 'demo: no agent binary');
    };
  });

  Future<void> save(WidgetTester tester, String file) async {
    if (!shots) return;
    _patchGlyphs(tester.binding.renderViews.first);
    await tester.pump();
    final b = key.currentContext!.findRenderObject()! as RenderRepaintBoundary;
    await tester.runAsync(() async {
      final img = await b.toImage(pixelRatio: 2);
      final png = await img.toByteData(format: ui.ImageByteFormat.png);
      File('$_out/$file').writeAsBytesSync(png!.buffer.asUint8List());
      img.dispose();
    });
  }

  /// Нажать кнопку или строку по её подписи и дать шторке раскрыться.
  Future<void> tapText(WidgetTester tester, String text, {bool contains = false}) async {
    final f = contains ? find.textContaining(text, findRichText: true) : find.text(text);
    expect(f, findsWidgets, reason: 'на экране нет «$text»');
    await tester.tap(f.first, warnIfMissed: false);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 500));
    await tester.pump(const Duration(milliseconds: 500));
  }

  Future<void> openGithub(WidgetTester tester, _DemoModel m) async {
    // GitHub — в «Недавних», первом экране списка: раскрываем там.
    openCard.value = recCardKey(_recGithub, used: true);
    // Первый кадр запускает раскрытие, следующие доводят его до конца.
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    await tester.pump(const Duration(milliseconds: 600));
  }

  final list = <_Shot>[
    const _Shot('01-secrets', Tabs.res),
    _Shot('02-record', Tabs.res, favs: false, then: openGithub),
    const _Shot('03-servers', Tabs.srv),
    const _Shot('04-ai', Tabs.access),
    const _Shot('05-comm', Tabs.comm),
    const _Shot('06-keys', Tabs.keys),
    const _Shot('07-sync', Tabs.work),
    _Shot('08-readiness', Tabs.set, then: (tester, m) async {
      setPanePage.value = 0;
      await tester.pump(const Duration(milliseconds: 600));
      await tapText(tester, tr('rd_grp_done').split('%s').first, contains: true);
    }),
    _Shot('09-touch', Tabs.res, favs: false, then: (tester, m) async {
      openCard.value = recCardKey(_recBank, used: true);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pump(const Duration(milliseconds: 600));
      m.waitTouch(_recBank);
      await tester.pump(const Duration(milliseconds: 100));
      await tester.pump(const Duration(milliseconds: 700));
    }),
    _Shot('10-help', Tabs.help, then: (tester, m) => tapText(tester, tr('h_start_t'), contains: true)),
    _Shot('11-ai-journal', Tabs.access, then: (tester, m) => tapText(tester, tr('acc_journal'))),
    _Shot('12-sync-setup', Tabs.work, then: (tester, m) => tapText(tester, tr('gs_setup'))),
    const _Shot('13-secrets-light', Tabs.res, theme: 'paper'),
    const _Shot('14-secrets-narrow', Tabs.res, narrow: true),
    _Shot('15-record-narrow', Tabs.res, narrow: true, favs: false, then: openGithub),
    const _Shot('16-keys-narrow', Tabs.keys, narrow: true),
    // Агент просит доступ: кто он, откуда (проверено службой) и зачем.
    _Shot('17-ai-request', Tabs.access, scene: 'ai', then: (tester, m) async {
      _aiAsk = _aiAskJson();
      m.aiRequest = _aiAsk;
      m.notifyListeners();
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      await tester.pump(const Duration(milliseconds: 600));
    }),
    // Смена пароля сервера в одно нажатие: новый проверен входом.
    _Shot('18-pw-change', Tabs.rot, scene: 'pw', then: (tester, m) async {
      final r = m.records.firstWhere((x) => x.name == _l('Мониторинг', 'Monitoring'));
      unawaited(pwChangeSheet(navKey.currentContext!, m, r));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      await tester.pump(const Duration(milliseconds: 600));
      await tapText(tester, tr('pw_srv_go'), contains: true);
    }),
    // «Показать изменения»: что сделает защита SSH, не трогая сервер.
    _Shot('19-preview', Tabs.srv, scene: 'preview', then: (tester, m) async {
      // Только «Дом»: раскрытая карточка NAS влезает в кадр целиком.
      await tapText(tester, _l('Дом', 'Home'));
      await tapText(tester, 'NAS');
      final more = find.byTooltip(tr('srv_more'));
      expect(more, findsWidgets);
      await tester.tap(more.first, warnIfMissed: false);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 500));
      await tapText(tester, tr('srv_preview'));
    },
        // Фильтр места живёт в панели между сценами — снимаем его.
        after: (tester, m) => tapText(tester, _l('Дом', 'Home'))),
    // «Проверить доступ»: кого пускает записанное, а кого уже нет.
    _Shot('20-check-access', Tabs.srv, scene: 'check',
        then: (tester, m) => tapText(tester, tr('srv_access_check'), contains: true)),
    // Здоровье паролей: слабые, повторы, утечки, давно не менялись.
    _Shot('21-health', Tabs.res, favs: false, scene: 'health', then: (tester, m) async {
      m.pwFlags = {
        _l('Онлайн-кинотеатр', 'Streaming'): {'pwned'},
        'Google': {'reused'},
        _l('Маркетплейс', 'Online store'): {'reused'},
        _l('Роутер', 'Router'): {'weak'},
      };
      m.pwChecked = true;
      m.notifyListeners();
      await tester.pump(const Duration(milliseconds: 300));
      await tapText(tester, tr('v2_attn'), contains: true);
    }),
    // API: жив ли токен — зелёный работает, красный нет, серый не проверялся.
    const _Shot('22-tokens', Tabs.api, scene: 'tokens'),
    // Коллеге — свой ключ на сервер; отозвать в одно нажатие.
    _Shot('23-colleague', Tabs.people, scene: 'colleague', then: (tester, m) async {
      await tapText(tester, tr('ppl_acc_btn'), contains: true);
      // Отметить ещё один сервер — кнопка «Выдать и отправить» оживает.
      final sw = find.byType(Sw);
      expect(sw, findsWidgets);
      await tester.tap(sw.last, warnIfMissed: false);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 500));
    }),
    // Плейбук после «Проверить»: что поменялось бы на NAS, рядом «Применить».
    _Shot('24-playbook', Tabs.play, scene: 'playbook', then: (tester, m) async {
      await tapText(tester, _l('Защита SSH', 'SSH hardening'));
      await tapText(tester, tr('pb_check'));
      // Вниз — чтобы вывод прогона целиком попал в кадр.
      final tail = find.textContaining('PLAY RECAP');
      expect(tail, findsOneWidget);
      unawaited(Scrollable.ensureVisible(tail.evaluate().first, alignment: 1));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 300));
    }),
    if (_changes) ...[
      const _Shot('c1-api', Tabs.api),
      _Shot('c2-card', Tabs.res, favs: false, then: (tester, m) async {
        openCard.value = recCardKey('Cloudflare', used: true);
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pump(const Duration(milliseconds: 600));
      }),
      _Shot('c3-form', Tabs.res, then: (tester, m) async {
        final r = m.records.firstWhere((x) => x.name == 'Cloudflare');
        openRecordForm(navKey.currentContext!, m, edit: r);
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 600));
        await tester.pump(const Duration(milliseconds: 600));
        // Вниз — к блокам токенов: раскрыть «Ещё доступы» и докрутить.
        final more = find.text(tr('f_more'));
        if (more.evaluate().isNotEmpty) {
          await tester.ensureVisible(more.first);
          await tester.pump(const Duration(milliseconds: 300));
          final open = find.textContaining(tr('f_used'), findRichText: true);
          if (open.evaluate().isEmpty) await tapText(tester, tr('f_more'));
        }
        final used = find.textContaining(tr('f_used'), findRichText: true);
        if (used.evaluate().isNotEmpty) {
          await tester.ensureVisible(used.at(used.evaluate().length > 1 ? 1 : 0));
          await tester.pump(const Duration(milliseconds: 600));
        }
      }),
      _Shot('c4-other', Tabs.res, favs: false, then: (tester, m) async {
        openCard.value = recCardKey(_l('Ноутбук Анны', 'Anna\'s laptop'), used: true);
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pump(const Duration(milliseconds: 600));
      }),
      _Shot('c5-browsers', Tabs.set, then: (tester, m) async {
        setPanePage.value = 5;
        await tester.pump(const Duration(milliseconds: 700));
        await tester.pump(const Duration(milliseconds: 700));
      }),
      _Shot('c6-readiness', Tabs.set, then: (tester, m) async {
        setPanePage.value = 0;
        await tester.pump(const Duration(milliseconds: 700));
        await tester.pump(const Duration(milliseconds: 700));
      }),
    ],
  ];

  // Встреча ключа на воротах — кадрами для GIF: «вставьте ключ», потом
  // ключ появляется и доигрывается оборот. XFLOAT_ANIM=1.
  final anim = Platform.environment['XFLOAT_ANIM'] == '1';
  for (final lang in ['ru', 'en']) {
    testWidgets('gate-insert.$lang', (tester) async {
      if (!anim) return;
      uiLang = lang;
      catStore = defaultCats();
      tagStore = defaultTags();
      final settings = _settings()..motion = true;
      settings.apply();
      final m = _DemoModel();
      m.status = DaemonStatus.from({..._statusJson(), 'state': 'locked', 'present': false, 'serial': null});
      final dir = '$_out/gate-insert.$lang';
      Directory(dir).createSync(recursive: true);
      await tester.binding.setSurfaceSize(Size(_shotW ?? 880, _shotH ?? 640));
      await tester.pumpWidget(RepaintBoundary(key: key, child: App(model: m, settings: settings)));
      var n = 0;
      Future<void> frames(int count) async {
        for (var i = 0; i < count; i++) {
          await tester.pump(const Duration(milliseconds: 1000 ~/ 15));
          _patchGlyphs(tester.binding.renderViews.first);
          final b = key.currentContext!.findRenderObject()! as RenderRepaintBoundary;
          await tester.runAsync(() async {
            final img = await b.toImage(pixelRatio: 1.5);
            final png = await img.toByteData(format: ui.ImageByteFormat.png);
            File('$dir/${(n++).toString().padLeft(4, '0')}.png').writeAsBytesSync(png!.buffer.asUint8List());
            img.dispose();
          });
        }
      }
      await frames(30);
      m.status = DaemonStatus.from({..._statusJson(), 'state': 'locked', 'present': true});
      m.notifyListeners();
      await frames(75);
      await tester.pumpWidget(const SizedBox.shrink());
      for (var i = 0; i < 4; i++) {
        await tester.pump(const Duration(seconds: 10));
      }
      await tester.binding.setSurfaceSize(null);
    });
  }

  for (final lang in ['ru', 'en']) {
    for (final s in list) {
      testWidgets('${s.name}.$lang', (tester) async {
        uiLang = lang;
        _scene = s.scene;
        _aiAsk = null;
        // Справочники категорий и тегов держат имена на языке, при котором
        // их создали, — пересоздаём под язык снимка.
        catStore = defaultCats();
        tagStore = defaultTags();
        openCard.value = null;
        final settings = _settings(theme: s.theme);
        if (!s.favs) settings.favorites = [];
        settings.apply();
        // Имя и роль агента в листе запроса берутся из живых настроек.
        if (s.scene == 'ai') liveSettings = settings;
        final m = _DemoModel()..requestedTab = s.tab;
        await tester.binding.setSurfaceSize(s.narrow ? const Size(420, 760) : Size(_shotW ?? kMaxWidth, _shotH ?? 800));
        await tester.pumpWidget(RepaintBoundary(key: key, child: App(model: m, settings: settings)));
        await tester.pump(const Duration(milliseconds: 700));
        await tester.pump(const Duration(milliseconds: 700));
        if (s.then != null) await s.then!(tester, m);
        expect(tester.takeException(), isNull, reason: '${s.name}.$lang — что-то вылезло за край');
        await save(tester, '${s.name}.$lang.png');
        if (s.after != null) await s.after!(tester, m);

        m.stopTouch();
        openCard.value = null;
        // Шторки (журнал, git) живут в навигаторе — закрываем их до
        // разборки сцены, иначе их таймеры переживут проверку.
        navKey.currentState?.popUntil((r) => r.isFirst);
        await tester.pump(const Duration(milliseconds: 500));
        await tester.pumpWidget(const SizedBox.shrink());
        for (var i = 0; i < 4; i++) {
          await tester.pump(const Duration(seconds: 10));
        }
        await tester.binding.setSurfaceSize(null);
        _scene = '';
        _aiAsk = null;
        liveSettings = null;
        expect(_leaks, 0, reason: 'экран пытался запустить бинарь агента');
      });
    }
  }
}
