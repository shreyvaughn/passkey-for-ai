// passkey: a Claude Code PreToolUse hook that asks for Touch ID before risky tool calls.
//
//   passkey hook            read the hook JSON on stdin, decide, exit 0 (allow) or 2 (block)
//   passkey status          show mode, presets, rules, approval and open approval windows
//   passkey lock            close every open approval window now
//   passkey check-config    validate the config and presets
//   passkey approve         approve config changes with Touch ID (alias: seal)
//   passkey test-dialog     show one Touch ID prompt
//   passkey install-hook    register the hook in ~/.claude/settings.json (Touch ID)
//   passkey uninstall-hook  remove it again (Touch ID)
//   passkey builtin stripe  print the built-in Stripe rules
//
// Decision order for each tool call:
//   1. Any matching rule with action "block"  -> blocked, no prompt. Touch ID cannot override it.
//   2. Any matching rule with action "auth"   -> Touch ID (or an open approval window, in window mode).
//   3. Nothing matches                        -> allowed, the hook stays silent.
//
// Passkey never stops unrelated work. If the config is broken, or changed without a Touch ID
// approval, the hook keeps the rules you last approved (or the built-in Stripe rules if you never
// approved any), adds whatever the current files ask for, and runs in per-call mode. Tool calls
// that match no rule run as normal. Only Touch ID is accepted: there is no password fallback.

import CryptoKit
import Foundation
import LocalAuthentication

// MARK: - Paths

let fm = FileManager.default
let env = ProcessInfo.processInfo.environment

#if TESTING
let userDir = env["PASSKEY_HOME"] ?? "/tmp/passkey-test"
let systemDir = env["PASSKEY_SYSTEM"] ?? "/nonexistent/passkey"
#else
let userDir = fm.homeDirectoryForCurrentUser.path + "/.claude/passkey"
let systemDir = "/usr/local/etc/passkey"  // hardened install: root-owned config wins
#endif

let stateDir = userDir + "/state"
let teamDir = userDir + "/team"
let realHome = fm.homeDirectoryForCurrentUser.path
// The folder the tool call runs in, from the hook input. Relative paths resolve against it.
var eventCwd = fm.currentDirectoryPath
let auditLog = userDir + "/audit.log"

func configDir() -> String {
  fm.fileExists(atPath: systemDir + "/config.json") ? systemDir : userDir
}

func stderr(_ s: String) { FileHandle.standardError.write((s + "\n").data(using: .utf8)!) }

func now() -> TimeInterval {
  #if TESTING
  if let n = env["PASSKEY_NOW"], let t = TimeInterval(n) { return t }
  #endif
  return Date().timeIntervalSince1970
}

func audit(_ line: String) {
  try? fm.createDirectory(atPath: userDir, withIntermediateDirectories: true)
  let stamp = ISO8601DateFormatter().string(from: Date(timeIntervalSince1970: now()))
  let data = "\(stamp) \(line)\n".data(using: .utf8)!
  if let h = FileHandle(forWritingAtPath: auditLog) {
    h.seekToEndOfFile(); h.write(data); h.closeFile()
  } else {
    fm.createFile(atPath: auditLog, contents: data, attributes: [.posixPermissions: 0o600])
  }
}

func ensureStateDir() {
  try? fm.createDirectory(atPath: stateDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
}

// MARK: - Config

struct Amount { let keys: Set<String>; let divisor: Double; let prefix: String }

struct Rule {
  let name: String
  let tool: NSRegularExpression
  let field: String?
  let patterns: [NSRegularExpression]
  let notPattern: NSRegularExpression?
  let maxKeys: Set<String>
  let maxLimit: Double?
  let action: String          // "block" | "auth"
  let reason: String
  let describe: [String: String]
  let amount: Amount?
  let liveFlag: String?
  let alwaysAsk: Bool
  var scope: String? = nil    // "command": patterns must all match inside one command the shell runs
}

struct Config {
  var mode = "per-call"       // "per-call" | "window"
  var windowMinutes = 15.0
  var rules: [Rule] = []
  var presets: [String] = []
  var hardened = false
  var dir = ""
  var fingerprint = ""        // SHA-256 over config.json and every preset file it loads
  var files: [(String, String)] = []  // (path, sha256) of every file read
  var raw: [String: Data] = [:]       // the bytes of every file read
}

struct ConfigError: Error, CustomStringConvertible { let description: String }

func regex(_ p: String, _ ctx: String) throws -> NSRegularExpression {
  do { return try NSRegularExpression(pattern: p, options: [.caseInsensitive]) }
  catch { throw ConfigError(description: "bad regex in \(ctx): \(p)") }
}

func parseRule(_ d: [String: Any], _ ctx: String) throws -> Rule {
  let name = d["name"] as? String ?? "unnamed"
  let c = "\(ctx) rule \"\(safe(name))\""
  guard !hasControl(name) else { throw ConfigError(description: "\(c) has control characters in its name") }
  guard let tool = d["tool"] as? String else { throw ConfigError(description: "\(c) needs a \"tool\" regex") }
  guard let action = d["action"] as? String, action == "block" || action == "auth" else {
    throw ConfigError(description: "\(c) needs \"action\": \"block\" or \"auth\"")
  }
  var pats: [String] = []
  if let p = d["pattern"] {
    if let s = p as? String { pats = [s] } else if let a = p as? [String] { pats = a }
    else { throw ConfigError(description: "\(c) \"pattern\" must be a string or a list of strings") }
  }
  func typed<T>(_ key: String, _ type: T.Type) throws -> T? {
    guard let v = d[key] else { return nil }
    guard let t = v as? T else { throw ConfigError(description: "\(c) \"\(key)\" has the wrong type") }
    return t
  }
  if let b = d["always_ask"] as? NSNumber, !isBool(b) { throw ConfigError(description: "\(c) \"always_ask\" must be true or false") }
  _ = try typed("always_ask", Bool.self)
  _ = try typed("describe", [String: String].self)
  _ = try typed("field", String.self)
  _ = try typed("not_pattern", String.self)
  _ = try typed("reason", String.self)
  _ = try typed("live_flag", String.self)
  _ = try typed("scope", String.self)
  if let sc = d["scope"] as? String, sc != "command" { throw ConfigError(description: "\(c) \"scope\" can only be \"command\"") }
  var maxKeys: Set<String> = [], maxLimit: Double? = nil
  if let m = d["max"] as? [String: Any] {
    maxKeys = Set(m["keys"] as? [String] ?? [])
    maxLimit = (m["limit"] as? NSNumber)?.doubleValue
    if maxKeys.isEmpty || maxLimit == nil { throw ConfigError(description: "\(c) \"max\" needs keys and limit") }
  }
  var amount: Amount? = nil
  if let a = d["amount"] as? [String: Any] {
    amount = Amount(keys: Set(a["keys"] as? [String] ?? []),
                    divisor: (a["divisor"] as? NSNumber)?.doubleValue ?? 1,
                    prefix: a["prefix"] as? String ?? "")
  }
  return Rule(
    name: name,
    tool: try regex(tool, c),
    field: d["field"] as? String,
    patterns: try pats.map { try regex($0, c) },
    notPattern: try (d["not_pattern"] as? String).map { try regex($0, c) },
    maxKeys: maxKeys, maxLimit: maxLimit,
    action: action,
    reason: d["reason"] as? String ?? name,
    describe: d["describe"] as? [String: String] ?? [:],
    amount: amount,
    liveFlag: d["live_flag"] as? String,
    alwaysAsk: d["always_ask"] as? Bool ?? false,
    scope: d["scope"] as? String)
}

// Read a file once, refusing symlinks, so the bytes we parse are the bytes we fingerprint.
func readNoFollow(_ path: String) -> Data? {
  let fd = open(path, O_RDONLY | O_NOFOLLOW)
  guard fd >= 0 else { return nil }
  defer { close(fd) }
  var st = stat()
  guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_size < 4_000_000 else { return nil }
  return FileHandle(fileDescriptor: fd, closeOnDealloc: false).readDataToEndOfFile()
}

func readJSON(_ path: String, _ reader: (String) -> Data?, into files: inout [(String, Data)]) throws -> [String: Any] {
  guard let data = reader(path) else { throw ConfigError(description: "cannot read \(path) (missing, a symlink, or not a regular file)") }
  guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
    throw ConfigError(description: "\(path) is not a JSON object")
  }
  files.append((path, data))
  return obj
}

// Hardened install: the config, presets and every parent folder must be root-owned and
// not writable by group or others, or the config is treated as broken.
func checkRootOwned(_ paths: [String]) throws {
  #if !TESTING
  var all = Set<String>()
  for p in paths {
    var cur = (p as NSString).standardizingPath
    while true { all.insert(cur); if cur == "/" { break }; cur = (cur as NSString).deletingLastPathComponent }
  }
  for p in all {
    var st = stat()
    guard lstat(p, &st) == 0 else { throw ConfigError(description: "cannot stat \(p)") }
    if st.st_uid != 0 || (st.st_mode & 0o022) != 0 {
      throw ConfigError(description: "hardened install is unsafe: \(p) must be owned by root and not group/world-writable")
    }
  }
  #endif
}

// MARK: - Team license
// Everything that runs on one Mac is free: the guard, every preset and custom rules need no license.
// The signed license below is for the hosted Team service only. It arrives with `passkey team sync`,
// is checked offline against the built-in public key and decides whether a signed team policy applies.

#if TESTING
let licensePublicKey = env["PASSKEY_LICENSE_KEY"] ?? "FkZfFc2QqdhQRFUYmntxn0YK3zYO1k+JS2eIE3+JqzI="
#else
let licensePublicKey = "FkZfFc2QqdhQRFUYmntxn0YK3zYO1k+JS2eIE3+JqzI="
#endif

struct License {
  let id: String, plan: String, email: String
  let seats: Int
  let issued: Double
  let expires: Double?   // nil: never (lifetime)
}

enum LicenseState {
  case none
  case invalid(String)
  case expired(License)
  case valid(License)
}

func licenseSigned(_ d: [String: Any]) -> Data? {
  guard let id = d["id"] as? String, let plan = d["plan"] as? String, let email = d["email"] as? String,
        let seats = d["seats"] as? Int, let issued = (d["issued"] as? NSNumber)?.int64Value else { return nil }
  var exp = "never"
  if let e = d["expires"], !(e is NSNull) { guard let n = e as? NSNumber else { return nil }; exp = String(n.int64Value) }
  return Data("passkey-license|v1|\(id)|\(plan)|\(seats)|\(email)|\(issued)|\(exp)".utf8)
}

func parseLicense(_ data: Data) -> LicenseState {
  guard let d = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any], d["v"] as? Int == 1 else {
    return .invalid("not a license file")
  }
  guard let msg = licenseSigned(d), let sigB = d["sig"] as? String, let sig = Data(base64Encoded: sigB),
        let keyData = Data(base64Encoded: licensePublicKey),
        let key = try? Curve25519.Signing.PublicKey(rawRepresentation: keyData),
        key.isValidSignature(sig, for: msg) else { return .invalid("the signature does not match") }
  let plan = d["plan"] as! String
  guard plan == "pro" || plan == "team" else { return .invalid("unknown plan \(safe(plan))") }
  var expires: Double? = nil
  if let e = d["expires"] as? NSNumber, !(d["expires"] is NSNull) { expires = e.doubleValue }
  let lic = License(id: d["id"] as! String, plan: plan, email: d["email"] as! String, seats: d["seats"] as! Int,
                    issued: (d["issued"] as! NSNumber).doubleValue, expires: expires)
  if let e = expires, e < now() { return .expired(lic) }
  return .valid(lic)
}

func licenseSummary(_ s: LicenseState) -> String {
  switch s {
  case .none: return "none"
  case .invalid(let why): return "not valid: \(why). The team policy is not applied."
  case .expired(let l): return "\(l.plan) license \(l.id) ended \(isoDay(l.expires ?? 0)). The team policy is not applied."
  case .valid(let l):
    let until = l.expires.map { "until \(isoDay($0))" } ?? "lifetime"
    return "\(l.plan), \(until), \(l.seats) seat\(l.seats == 1 ? "" : "s"), \(safe(l.email)) (\(l.id))"
  }
}

func isoDay(_ t: Double) -> String {
  let f = DateFormatter(); f.dateFormat = "yyyy-MM-dd"; f.timeZone = TimeZone(identifier: "UTC")
  return f.string(from: Date(timeIntervalSince1970: t))
}

func parseRuleList(_ value: Any?, _ ctx: String) throws -> [Rule] {
  guard let value = value else { return [] }
  guard let rules = value as? [[String: Any]], (value as? [Any])?.count == rules.count else {
    throw ConfigError(description: "\(ctx) needs \"rules\": a list of rule objects")
  }
  return try rules.map { try parseRule($0, ctx) }
}

// `reader` lets the same parser load the live files or the snapshot stored with the last approval.
func loadConfig(from reader: (String) -> Data? = readNoFollow, dir: String = configDir(), live: Bool = true) throws -> Config {
  var read: [(String, Data)] = []
  let raw = try readJSON(dir + "/config.json", reader, into: &read)
  var cfg = Config()
  cfg.dir = dir
  if let m = raw["mode"] {
    guard let m = m as? String, m == "per-call" || m == "window" else {
      throw ConfigError(description: "mode must be \"per-call\" or \"window\"")
    }
    cfg.mode = m
  }
  if let w = raw["window_minutes"] {
    guard let w = w as? NSNumber, !isBool(w), w.doubleValue >= 1, w.doubleValue <= 120 else {
      throw ConfigError(description: "window_minutes must be a number between 1 and 120")
    }
    cfg.windowMinutes = w.doubleValue
  }
  if let f = raw["allow_password_fallback"] {
    guard let n = f as? NSNumber, isBool(n), !n.boolValue else {
      throw ConfigError(description: "allow_password_fallback is no longer supported: passkey accepts Touch ID only. Remove the line.")
    }
  }
  if let p = raw["presets"] {
    guard let arr = p as? [String] else { throw ConfigError(description: "presets must be a list of names") }
    cfg.presets = arr
  }
  for p in cfg.presets {
    guard p.range(of: "^[a-z0-9-]+$", options: .regularExpression) != nil else {
      throw ConfigError(description: "bad preset name \(safe(p))")
    }
    let preset = try readJSON("\(dir)/presets/\(p).json", reader, into: &read)
    guard preset["rules"] != nil else { throw ConfigError(description: "preset \(p) needs \"rules\": a list of rule objects") }
    cfg.rules += try parseRuleList(preset["rules"], "preset \(p)")
  }
  cfg.rules += try parseRuleList(raw["rules"], "config")
  if live && dir == systemDir { try checkRootOwned(read.map { $0.0 } + [dir + "/presets"]) }
  cfg.hardened = live && dir == systemDir
  var h = SHA256()
  for (path, data) in read {
    let fileHash = hex(SHA256.hash(data: data))
    cfg.files.append((path, fileHash))
    cfg.raw[path] = data
    h.update(data: Data("\(path)\u{0}\(fileHash)\u{0}".utf8))
  }
  cfg.fingerprint = hex(h.finalize())
  return cfg
}

func builtinRules(_ json: String, _ ctx: String) -> [Rule] {
  let obj = try! JSONSerialization.jsonObject(with: Data(json.utf8)) as! [String: Any]
  return try! parseRuleList(obj["rules"], ctx)
}

// MARK: - Built-in rules
// The guard is always on. The Stripe rules are the fallback when no approved config exists.
// tests/run.sh checks that stripeJSON matches presets/stripe.json.

let guardJSON = #"""
{
  "name": "guard",
  "description": "Built in and always on. Stops Claude from changing, reading the secrets of, or removing passkey, and asks for Touch ID before it changes Claude Code settings (that is how a hook gets removed). The shell, MCP and search checks are built into the code and fire on what a command does, never on a mention of passkey.",
  "rules": [
    {
      "name": "guard-edit-files",
      "tool": "Edit|Write|MultiEdit|NotebookEdit",
      "field": "file_path",
      "pattern": "(?mi)(^|/)(users|home)/[^/]+/\\.claude/passkey(/|$)|^/(private/)?var/root/\\.claude/passkey(/|$)|^/usr/local/(etc|libexec)/passkey(/|$)",
      "action": "block",
      "reason": "editing the installed passkey files"
    },
    {
      "name": "guard-read-secrets",
      "tool": "Read",
      "field": "file_path",
      "pattern": "(?mi)(^|/)(users|home)/[^/]+/\\.claude/passkey/(state|team)(/|$)|^/(private/)?var/root/\\.claude/passkey/(state|team)(/|$)|^/usr/local/etc/passkey/team\\.json$",
      "action": "block",
      "reason": "reading passkey's signing key, approval record or team files"
    },
    {
      "name": "guard-settings-edit",
      "tool": "Edit|Write|MultiEdit",
      "field": "file_path",
      "pattern": "(?m)\\.claude/settings(\\.local)?\\.json$",
      "action": "auth",
      "always_ask": true,
      "describe": { "*": "edit Claude Code settings ({value}), which can turn passkey off" }
    }
  ]
}
"""#

let stripeJSON = #"""
{
  "name": "stripe",
  "description": "Stripe MCP servers (any name containing stripe), the Stripe CLI, Stripe SDKs and api.stripe.com. Money-out, deletes, keys, webhooks and account changes are blocked outright. Everything else that touches your account asks for Touch ID.",
  "rules": [
    {
      "name": "stripe-account-tools",
      "tool": "mcp__.*stripe.*__(atlas_company_formation|manage_stripe_accounts)",
      "action": "block",
      "reason": "creating Stripe accounts or changing account permissions"
    },
    {
      "name": "stripe-money-out",
      "tool": "mcp__.*stripe.*__(?!stripe_api_read$).*",
      "field": "stripe_api_operation_id",
      "pattern": "refund|payout|transfer|topup|reversal|CreditNote|Dispute|InvoicePay|MarkUncollectible|BalanceTransaction|CashBalance|FundingInstructions|Coupon|PromotionCode|Delete|ApiKey|WebhookEndpoint|^PostAccount|Capability|ExternalAccount|BankAccount|Persons|Treasury|Issuing|Climate|PaymentMethodConfiguration|Apps|Reporting",
      "action": "block",
      "reason": "money out, deletes, API keys, webhooks or account-level changes"
    },
    {
      "name": "stripe-money-out-tools",
      "tool": "mcp__.*stripe.*__(?!(list|get|search|retrieve|fetch)_)\\w*(refund|payout|transfer|topup|reversal|credit_note|dispute|delete|cancel|coupon|promotion|api_key|webhook|bank|person|treasury|issuing|capability)\\w*",
      "action": "block",
      "reason": "money out, deletes, cancellations, API keys or webhooks through a Stripe tool"
    },
    {
      "name": "stripe-large-amount",
      "tool": "mcp__.*stripe.*__(?!stripe_api_read$).*",
      "max": { "keys": ["*amount*"], "limit": 100000 },
      "action": "block",
      "reason": "an amount over $1,000, or an amount that could not be read (raise the limit if you bill more)"
    },
    {
      "name": "stripe-shell-live-key",
      "tool": "Bash",
      "pattern": "\\b(sk|rk)_live_",
      "action": "block",
      "reason": "a live Stripe secret key in a shell command"
    },
    {
      "name": "stripe-shell-money-out",
      "tool": "Bash",
      "pattern": [
        "\\bstripe\\b|stripe\\.com|\\bSTRIPE_(SECRET|API|KEY)",
        "refund|payout|transfer|topup|reversal|credit_?note|dispute|external_account|bank_account|api_key|webhook_endpoint|/v1/accounts|treasury|issuing|(-X|--request)\\W*delete|\\sdelete\\b|\\.del\\("
      ],
      "action": "block",
      "reason": "money out, deletes or account changes through the Stripe CLI, an SDK or the API"
    },
    {
      "name": "stripe-mcp",
      "tool": "mcp__.*stripe.*__(?!(search_stripe_documentation|stripe_api_search|stripe_api_details|send_stripe_feedback)$).*",
      "field": "stripe_api_operation_id",
      "action": "auth",
      "describe": {
        "Get*": "read Stripe data (no changes)",
        "PostCustomers": "create a Stripe customer",
        "PostInvoices": "create a draft invoice",
        "PostInvoiceitems": "add a line to an invoice",
        "PostInvoicesInvoiceFinalize": "finalize an invoice (makes the pay link)",
        "PostInvoicesInvoiceSend": "email an invoice to the customer",
        "PostInvoicesInvoiceVoid": "void an invoice",
        "PostPaymentLinks": "create a payment link",
        "PostProducts": "create a product",
        "PostPrices": "create a price"
      },
      "amount": { "keys": ["*amount*"], "divisor": 100, "prefix": "$" },
      "live_flag": "livemode"
    },
    {
      "name": "stripe-customer-facing",
      "tool": "mcp__.*stripe.*__.*",
      "field": "stripe_api_operation_id",
      "pattern": "Finalize|Send|PaymentLinks|CheckoutSessions|Subscriptions|Void|Quotes",
      "action": "auth",
      "always_ask": true
    },
    {
      "name": "stripe-shell",
      "tool": "Bash",
      "pattern": "\\bstripe\\b|stripe\\.com|\\bSTRIPE_(SECRET|API|KEY)",
      "action": "auth",
      "describe": { "*": "run a Stripe terminal command: {value}" }
    }
  ]
}
"""#

// MARK: - Matching

func lookup(_ obj: Any?, _ path: String) -> Any? {
  var cur = obj
  for part in path.split(separator: ".") { cur = (cur as? [String: Any])?[String(part)] }
  return cur
}

func isBool(_ n: NSNumber) -> Bool { CFGetTypeID(n) == CFBooleanGetTypeID() }

// Keys may be exact ("amount") or globs ("*amount*").
func keyMatches(_ k: String, _ keys: Set<String>) -> Bool {
  if keys.contains(k) { return true }
  for g in keys where g.contains("*") {
    let re = "^" + NSRegularExpression.escapedPattern(for: g).replacingOccurrences(of: "\\*", with: ".*") + "$"
    if k.range(of: re, options: [.regularExpression, .caseInsensitive]) != nil { return true }
  }
  return false
}

// Every number found under matching keys, at any depth, including JSON packed inside strings.
// A matching key whose value cannot be read as a number counts as infinity, so limits fail closed.
func numbers(in obj: Any, keys: Set<String>, depth: Int = 0) -> [Double] {
  if depth > 32 { return [.infinity] }
  var out: [Double] = []
  if let d = obj as? [String: Any] {
    for (k, v) in d {
      if keyMatches(k, keys) {
        if let n = v as? NSNumber { if !isBool(n) { out.append(n.doubleValue) } }
        else if let s = v as? String {
          let t = s.trimmingCharacters(in: .whitespacesAndNewlines).replacingOccurrences(of: "_", with: "")
          out.append(Double(t) ?? .infinity)
        } else if !(v is NSNull) && !(v is [String: Any]) && !(v is [Any]) { out.append(.infinity) }
      }
      out += numbers(in: v, keys: keys, depth: depth + 1)
    }
  } else if let a = obj as? [Any] {
    for v in a { out += numbers(in: v, keys: keys, depth: depth + 1) }
  } else if let s = (obj as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), let f = s.first, f == "{" || f == "[",
            let parsed = try? JSONSerialization.jsonObject(with: Data(s.utf8)) {
    out += numbers(in: parsed, keys: keys, depth: depth + 1)
  }
  return out
}

func compactJSON(_ obj: Any) -> String {
  guard JSONSerialization.isValidJSONObject(obj),
        let d = try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys, .withoutEscapingSlashes])
  else { return "\(obj)" }
  return String(data: d, encoding: .utf8) ?? ""
}

func normalizePath(_ s: String) -> String {
  var expanded = (s as NSString).expandingTildeInPath
  if !expanded.hasPrefix("/") { expanded = eventCwd + "/" + expanded }
  let std = (expanded as NSString).standardizingPath
  // resolve symlinks on the longest existing prefix (the file itself may not exist yet)
  var head = std, tail: [String] = []
  while !fm.fileExists(atPath: head) && head != "/" && !head.isEmpty {
    tail.insert((head as NSString).lastPathComponent, at: 0)
    head = (head as NSString).deletingLastPathComponent
  }
  let resolved = (head as NSString).resolvingSymlinksInPath
  let real = ([resolved] + tail).joined(separator: "/").replacingOccurrences(of: "//", with: "/")
  // rules see both forms, one per line; use (?m) for ^ and $ anchors
  return real == std ? std : std + "\n" + real
}

func fieldValue(_ rule: Rule, tool: String, input: [String: Any]) -> String {
  if let f = rule.field {
    var v = lookup(input, f)
    if v == nil && f == "file_path" { v = lookup(input, "notebook_path") }
    if let s = v as? String {
      // paths: collapse //, ./, ../ and symlinks so "~/.claude//x" cannot dodge a rule
      if f.hasSuffix("path") { return normalizePath(s) }
      return s
    }
    if let v = v { return compactJSON(v) }
    return ""
  }
  if tool == "Bash", let c = input["command"] as? String { return c }
  return compactJSON(input)
}

let shellToolRegex = try! NSRegularExpression(pattern:
  "mcp__.*terminal.*__(run_in_terminal|run_command|execute_command)|mcp__.*__(run_shell_command|shell_exec|exec_command|execute_command|run_command|bash)")

// The command a shell-running tool will run, with a separate argument list quoted onto it.
func shellText(_ tool: String, _ input: [String: Any]) -> String? {
  if tool == "Bash" { return input["command"] as? String }
  guard tool == "Monitor" || fullMatch(shellToolRegex, tool) else { return nil }
  var text: String? = nil
  for k in ["command", "cmd", "script", "commands", "input", "code"] {
    if let s = input[k] as? String { text = s; break }
    if let a = input[k] as? [Any] { text = a.map { ($0 as? String) ?? "\($0)" }.joined(separator: "\n"); break }
  }
  guard var t = text else { return nil }
  for k in ["args", "arguments", "argv"] {
    guard let a = input[k] as? [Any] else { continue }
    for v in a { t += " '" + ((v as? String) ?? "\(v)").replacingOccurrences(of: "'", with: "'\\''") + "'" }
  }
  return t
}

func isShellTool(_ tool: String, _ input: [String: Any]) -> Bool { tool != "Bash" && shellText(tool, input) != nil }

func found(_ re: NSRegularExpression, _ s: String) -> Bool {
  re.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)) != nil
}

func fullMatch(_ re: NSRegularExpression, _ s: String) -> Bool {
  guard let m = re.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)) else { return false }
  return m.range.location == 0 && m.range.length == (s as NSString).length
}

// Every string in the input, at any depth, so "DROP\nTABLE" is seen with its real newline.
func allStrings(_ obj: Any, depth: Int = 0, into out: inout [String]) {
  if depth > 32 { return }
  if let d = obj as? [String: Any] { for (_, v) in d { allStrings(v, depth: depth + 1, into: &out) } }
  else if let a = obj as? [Any] { for v in a { allStrings(v, depth: depth + 1, into: &out) } }
  else if let s = obj as? String { out.append(s) }
}

// What a pattern is matched against. Shell commands are matched as written and also as the shell
// reads them (quotes and escapes removed, variables expanded), so g''it p""ush and "$HOME" cannot
// dodge a rule. Other tools without a field are matched on their JSON and on every decoded string.
func matchValue(_ r: Rule, tool: String, input: [String: Any]) -> String {
  let v = fieldValue(r, tool: tool, input: input)
  if r.field != nil { return v }
  if tool == "Bash", let c = input["command"] as? String { return shellForms(c) }
  var strs: [String] = []
  allStrings(input, into: &strs)
  return strs.isEmpty ? v : v + "\n" + strs.joined(separator: "\n")
}

func matches(_ r: Rule, tool: String, input: [String: Any]) -> Bool {
  guard fullMatch(r.tool, tool) else { return false }
  // scope "command": the patterns must all match inside one command the shell runs. When part of the
  // command cannot be read (piped code, unset variables) the whole text is matched, as before.
  if r.scope == "command", tool == "Bash", r.field == nil, let c = input["command"] as? String {
    let g = shellGuard(c)
    if !g.stdinProgram && !g.indirect && !g.hits.contains(where: { $0.name == gParse.name }) {
      guard g.cmdLines.contains(where: { l in r.patterns.allSatisfy { found($0, l) } }) else { return false }
      if let np = r.notPattern, found(np, c) { return false }
      return true
    }
  }
  let value = matchValue(r, tool: tool, input: input)
  for p in r.patterns where !found(p, value) { return false }
  if let np = r.notPattern {
    if r.field != nil && lookup(input, r.field!) == nil { return false }  // field absent: nothing to check
    // exclusions see only the command as written, so a rewritten form cannot add an exclusion
    if found(np, fieldValue(r, tool: tool, input: input)) { return false }
  }
  if let limit = r.maxLimit {
    return numbers(in: input, keys: r.maxKeys).contains { $0 > limit }
  }
  return true
}

func shortTool(_ t: String) -> String {
  t.hasPrefix("mcp__") ? String(t.dropFirst(5)).replacingOccurrences(of: "__", with: ": ") : t
}

func oneLine(_ s: String, _ n: Int) -> String {
  let flat = s.replacingOccurrences(of: "\n", with: " ").trimmingCharacters(in: .whitespaces)
  return flat.count > n ? String(flat.prefix(n)) + "..." : flat
}

let labelChars = 110

// For the Touch ID sheet only: drop a leading "cd <folder> &&" (the sheet already names the project),
// so the part that matters comes first. The rules still see the full command.
func tidyCommand(_ s: String) -> String {
  var t = s.trimmingCharacters(in: .whitespacesAndNewlines)
  let here = (eventCwd as NSString).standardizingPath
  // Only a cd into the folder Claude is already in is dropped. Any cd elsewhere stays visible, so the sheet
  // never hides where the command runs.
  while let m = t.range(of: #"^cd\s+(?:"([^"]*)"|'([^']*)'|([^\s;&|]+))\s*(?:&&|;)\s*"#, options: .regularExpression) {
    let head = String(t[m])
    var target = head.dropFirst(2).trimmingCharacters(in: .whitespaces)
    target = String(target.prefix(while: { $0 != ";" && $0 != "&" })).trimmingCharacters(in: .whitespaces)
    if target.count >= 2, let q = target.first, (q == "\"" || q == "'"), target.last == q { target = String(target.dropFirst().dropLast()) }
    if target.contains("$") || target.contains("`") || target.hasPrefix("~") || target.hasPrefix("-") { break }
    let abs = target.hasPrefix("/") ? target : eventCwd + "/" + target
    if (abs as NSString).standardizingPath != here { break }
    t = String(t[m.upperBound...])
  }
  return t.isEmpty ? s : t
}

// The folder name the sheet shows: where Claude is working, or nil when that is not known.
func projectLabel() -> String? {
  let name = (eventCwd as NSString).lastPathComponent
  return name.isEmpty || name == "/" ? nil : oneLine(safe(name), 40)
}

func label(_ r: Rule, tool: String, input: [String: Any]) -> String {
  let raw = fieldValue(r, tool: tool, input: input)
  let value = tool == "Bash" ? tidyCommand(raw) : raw
  // exact key, then prefix keys like "Get*", then "*", then a generic default
  let prefixHit = r.describe.filter { $0.key.count > 1 && $0.key.hasSuffix("*") && value.hasPrefix(String($0.key.dropLast())) }
    .max { $0.key.count < $1.key.count }?.value
  var text = r.describe[value] ?? prefixHit ?? r.describe["*"] ?? (value.isEmpty || r.field == nil && tool != "Bash"
    ? "use \(shortTool(tool))" : "run \(oneLine(value, labelChars))")
  text = text.replacingOccurrences(of: "{tool}", with: shortTool(tool))
    .replacingOccurrences(of: "{value}", with: oneLine(value, labelChars))
  let shown = oneLine(value, labelChars)
  if shown.hasSuffix("...") && text.contains(shown) {
    text += " [only the first \(labelChars) of \(value.count) characters shown: deny if unsure]"
  }
  if let a = r.amount, let top = numbers(in: input, keys: a.keys).filter({ $0.isFinite }).max(), top > 0 {
    text += " for " + a.prefix + String(format: "%.2f", top / a.divisor)
  }
  if let lf = r.liveFlag, let n = lookup(input, lf) as? NSNumber, isBool(n) {
    text += n.boolValue ? " (LIVE)" : " (test)"
  }
  return text
}

// MARK: - Code guard
// The shell, MCP and search parts of the built-in guard. A shell command is read the way the shell
// reads it (quotes, escapes, variables, cd, globs, redirects, heredocs, and wrappers such as sudo,
// env and xargs), and the guard fires on what the command does to passkey: change or delete its
// files, stop it, read its signing key or approval record, or change Claude Code settings.
// Naming passkey, listing its folder, reading its config, grepping a repo or running
// `passkey status` all pass. Limits: the contents of script files are not read (`bash x.sh` is
// checked on its arguments only), and work can always be split across tool calls. Hardened mode
// (root-owned files) is the backstop for what a same-user check cannot see.

func uniq(_ a: [String]) -> [String] { var seen = Set<String>(); return a.filter { seen.insert($0).inserted } }
func pathForms(_ p: String) -> [String] { normalizePath(p).components(separatedBy: "\n") }

// True when p is root or inside it. Paths compare case-insensitively, as on a default macOS volume.
func under(_ p: String, _ root: String) -> Bool {
  let a = p.lowercased(), r = root.lowercased()
  if r == "/" || a == r { return true }
  return a.hasPrefix(r.hasSuffix("/") ? r : r + "/")
}

func ci(_ p: String) -> NSRegularExpression { try! NSRegularExpression(pattern: p, options: [.caseInsensitive]) }

let passkeyRoots = uniq([realHome + "/.claude/passkey", userDir, systemDir, "/usr/local/etc/passkey",
                         "/usr/local/libexec/passkey"].flatMap(pathForms))
// Secrets: the signing key and approval record in state/, and everything in team/ (the member key, the
// cached policy and license). A hardened install may keep team.json beside its config.
let stateRoots = uniq([realHome + "/.claude/passkey/state", stateDir, realHome + "/.claude/passkey/team", userDir + "/team",
                       systemDir + "/team.json", "/usr/local/etc/passkey/team.json"].flatMap(pathForms))
// managed settings sit above every other level and can turn hooks off
let managedSettings = "/Library/Application Support/ClaudeCode/managed-settings.json"
let settingsFiles = uniq([realHome + "/.claude/settings.json", realHome + "/.claude/settings.local.json",
                          settingsPath(), managedSettings].flatMap(pathForms))

// passkey lives in a home folder's .claude, never in a project's. Settings are protected in every
// .claude folder, because project settings can turn hooks off too.
let homeDir = #"(?:(?:^|/)(?:users|home)/+[^/]+|^/(?:private/+)?var/+root)/+"#
let reSecret = ci(homeDir + #"\.claude/+passkey/+(state|team)(/|$)|^/usr/local/etc/+passkey/+team\.json$"#)
let rePasskey = ci(homeDir + #"\.claude/+passkey(/|$)|^/usr/local/(etc|libexec)/+passkey(/|$)"#)
let reSettings = ci(#"(^|/)\.claude/+settings(\.local)?\.json$"#)
let reClaudeDir = ci(#"(^|/)\.claude/*$"#)
let reInClaude = ci(#"(^|/)\.claude(/|$)"#)
let reHoldsSecret = ci(homeDir + #"\.claude(/+passkey(/+(state|team))?)?/*$"#)
let reHoldsPasskey = ci(homeDir + #"\.claude(/+passkey)?/*$"#)

// in*: the path is that thing or inside it. holds*: the path is a folder that contains it.
struct PathClass {
  var inSecret = false, inPasskey = false, isSettings = false, inClaude = false
  var holdsSecret = false, holdsPasskey = false, holdsSettings = false
  mutating func merge(_ o: PathClass) {
    inSecret = inSecret || o.inSecret; inPasskey = inPasskey || o.inPasskey
    isSettings = isSettings || o.isSettings; inClaude = inClaude || o.inClaude
    holdsSecret = holdsSecret || o.holdsSecret; holdsPasskey = holdsPasskey || o.holdsPasskey
    holdsSettings = holdsSettings || o.holdsSettings
  }
}

// The path with ~ expanded, made absolute, and //, /./ and /../ removed by text alone. Foundation
// gives up on paths longer than PATH_MAX, so this form is always checked too.
func lexicalPath(_ raw: String) -> String {
  var s = raw
  if s == "~" || s.hasPrefix("~/") { s = realHome + s.dropFirst() }
  if !s.hasPrefix("/") { s = eventCwd + "/" + s }
  var parts: [Substring] = []
  for part in s.split(separator: "/", omittingEmptySubsequences: true) {
    if part == "." { continue }
    if part == ".." { _ = parts.popLast(); continue }
    parts.append(part)
  }
  return "/" + parts.joined(separator: "/")
}

func classify(_ raw: String) -> PathClass {
  var c = PathClass()
  guard !raw.isEmpty, !raw.contains("\n") else { return c }
  let lexical = lexicalPath(raw)
  // a path too long to check is treated as touching everything
  if lexical.count > 4096 {
    return PathClass(inSecret: true, inPasskey: true, isSettings: true, inClaude: true,
                     holdsSecret: true, holdsPasskey: true, holdsSettings: true)
  }
  let forms = lexical.count < 1000 ? uniq([lexical] + pathForms(lexical)) : [lexical]
  for p in forms where !p.isEmpty {
    let l = p.lowercased()
    if found(reSecret, p) || stateRoots.contains(where: { under(p, $0) }) { c.inSecret = true }
    if found(rePasskey, p) || passkeyRoots.contains(where: { under(p, $0) }) { c.inPasskey = true }
    if found(reSettings, p) || settingsFiles.contains(where: { $0.lowercased() == l }) { c.isSettings = true }
    if found(reInClaude, p) { c.inClaude = true }
    if found(reHoldsSecret, p) || stateRoots.contains(where: { under($0, p) }) { c.holdsSecret = true }
    if found(reHoldsPasskey, p) || passkeyRoots.contains(where: { under($0, p) }) { c.holdsPasskey = true }
    if found(reClaudeDir, p) || settingsFiles.contains(where: { under($0, p) && $0.lowercased() != l }) {
      c.holdsSettings = true
    }
  }
  return c
}

// MARK: Globs

let presetNames = ["stripe", "git", "publish", "shell-danger"]
let secretNames = ["window.key", "approval.json", "x.token", ".lock"]
// What passkey keeps in team/. These only count as secrets on a Mac that has a team folder.
let teamNames = ["team.json", "policy.json", "license.json", "ship.offset", "sync.stamp", "sync.lock"]
func teamPresent() -> Bool { passkeyRoots.contains { fm.fileExists(atPath: $0 + "/team") || fm.fileExists(atPath: $0 + "/team.json") } }
func activeSecretNames() -> [String] { teamPresent() ? secretNames + teamNames : secretNames }
let protectedNames = ["passkey", "state", "config.json", "presets", "bin", "audit.log", "settings.json",
                      "settings.local.json", ".claude"] + secretNames + presetNames.map { $0 + ".json" }

// Every path a glob could reach that matters: each root, the files passkey keeps there, the
// settings files, and all of their parent folders, with their classes worked out once.
var targetCache: [(String, PathClass)]? = nil
func guardTargets() -> [(String, PathClass)] {
  if let t = targetCache { return t }
  var t: [String] = []
  for r in passkeyRoots {
    t += [r, r + "/config.json", r + "/presets", r + "/bin", r + "/bin/passkey", r + "/audit.log"]
    t += presetNames.map { r + "/presets/\($0).json" }
  }
  for s in stateRoots + passkeyRoots.map({ $0 + "/state" }) { t += [s] + secretNames.map { s + "/" + $0 } }
  for r in passkeyRoots { t += [r + "/team", r + "/team.json"] + teamNames.map { r + "/team/" + $0 } }
  t += settingsFiles
  var all = Set<String>(["/"])
  for p in t {
    var cur = p
    while cur.count > 1 { all.insert(cur); cur = (cur as NSString).deletingLastPathComponent }
  }
  let out = all.sorted().map { ($0, classify($0)) }
  targetCache = out
  return out
}

// A bracket expression at ch[from] as a regex set and the index of its closing ]. .some(nil) when
// it is a literal [, nil when it cannot be read.
let posixClasses = ["alpha": "a-zA-Z", "alnum": "a-zA-Z0-9", "digit": "0-9", "lower": "a-z", "upper": "A-Z",
                    "space": "\\s", "xdigit": "0-9a-fA-F", "punct": "!-/:-@\\[-`{-~", "print": "\\x20-\\x7e",
                    "graph": "\\x21-\\x7e", "word": "\\w", "blank": " \\t", "cntrl": "\\x00-\\x1f"]
func globSet(_ ch: [Character], from: Int) -> (String, Int)?? {
  var k = from + 1
  var body = ""
  if k < ch.count && (ch[k] == "!" || ch[k] == "^") { body = "^"; k += 1 }
  var first = true
  while k < ch.count {
    let c = ch[k]
    if c == "]" && !first { return .some(("[" + body + "]", k)) }
    first = false
    if c == "[" && k + 1 < ch.count && ch[k + 1] == ":" {
      guard let end = (k + 2 < ch.count ? Array(ch[(k + 2)...]) : []).firstIndex(of: ":").map({ $0 + k + 2 }),
            end + 1 < ch.count, ch[end + 1] == "]",
            let cls = posixClasses[String(ch[(k + 2)..<end])] else { return nil }
      body += cls; k = end + 2; continue
    }
    if "\\[]&^".contains(c) { body += "\\" }
    body.append(c); k += 1
  }
  return .some(nil)
}

// {a..z} or {1..9..2} at ch[from]: the index of its closing }.
func braceSequence(_ ch: [Character], from: Int) -> Int? {
  guard let close = ch[from...].firstIndex(of: "}") else { return nil }
  let body = String(ch[(from + 1)..<close])
  let parts = body.components(separatedBy: "..")
  guard parts.count == 2 || parts.count == 3, parts.allSatisfy({ !$0.isEmpty && !$0.contains(",") && !$0.contains("{") }) else { return nil }
  return close
}

// A shell glob as an anchored regex. Nil when it cannot be read, which the caller treats as unknown.
func globRegex(_ pat: String) -> NSRegularExpression? {
  let ch = Array(pat)
  var out = "^", k = 0, braces = 0
  while k < ch.count {
    let x = ch[k]
    switch x {
    case "*":
      // ** (zsh, bash globstar) crosses folders
      if k + 1 < ch.count && ch[k + 1] == "*" {
        k += 1
        if k + 1 < ch.count && ch[k + 1] == "/" { k += 1; out += "(?:.*/)?" } else { out += ".*" }
      } else { out += "[^/]*" }
    case "?": out += "[^/]"
    case "[":
      guard let set = globSet(ch, from: k) else { return nil }
      if let (re, close) = set { out += re; k = close } else { out += "\\[" }
    case "{" where braceSequence(ch, from: k) != nil:
      // {a..z} expands to a run of names: any name
      out += "[^/]*"; k = braceSequence(ch, from: k)!
    case "{": braces += 1; out += "(?:"
    case "}" where braces > 0: braces -= 1; out += ")"
    case "," where braces > 0: out += "|"
    // extended globs (bash extglob, zsh extendedglob: ?(a|b), ^x, x~y, x#) are not read
    case "(", ")", "|", "^", "#": return nil
    case "~" where k + 1 < ch.count: return nil
    default: out += NSRegularExpression.escapedPattern(for: String(x))
    }
    k += 1
  }
  guard braces == 0 else { return nil }
  return try? NSRegularExpression(pattern: out + "/?$", options: [.caseInsensitive])
}

func globClass(_ pat: String, cwds: [String]) -> PathClass? {
  let firstGlob = pat.firstIndex(where: { "*?[{".contains($0) }) ?? pat.endIndex
  var prefix = "", rest = pat
  if let slash = pat[..<firstGlob].lastIndex(of: "/") {
    prefix = String(pat[...slash]); rest = String(pat[pat.index(after: slash)...])
  }
  var bases: [String] = []
  if prefix.hasPrefix("/") { bases = pathForms(prefix) }
  else {
    for d in cwds {
      let saved = eventCwd; eventCwd = d
      bases += pathForms(prefix.isEmpty ? "." : prefix)
      eventCwd = saved
    }
  }
  var c = PathClass()
  for b in uniq(bases) {
    guard let re = globRegex((b == "/" ? "" : b) + "/" + rest) else { return nil }
    for (t, tc) in guardTargets() where found(re, t) { c.merge(tc) }
  }
  return c
}

// Could this glob (as in --include, -name or a Grep glob) match any of these file names?
// For excludes: true only when the glob is readable and matches the name.
func strictGlobMatch(_ g: String, _ name: String) -> Bool {
  guard !g.isEmpty, let re = globRegex(g) else { return false }
  return found(re, name)
}
func lastPart(_ g: String) -> String {
  g.split(separator: "/").last.map(String.init) ?? g
}
// A folder exclude (or an rg `!glob`) that names the state folder. Only `state` counts: a search
// that starts inside an excluded folder may still read it, and a start inside `state` is caught
// as a direct read before this.
func excludesSecretFolder(_ g: String, _ name: String = "state") -> Bool {
  g.split(separator: "/").map(String.init).contains { part in
    part != "**" && part != "*" && strictGlobMatch(part, name)
  }
}
// On a Mac with a team folder the exclude must leave out team/ as well as state/.
func excludesSecretFolders(_ excludes: [String]) -> Bool {
  excludes.contains { excludesSecretFolder($0) } && (!teamPresent() || excludes.contains { excludesSecretFolder($0, "team") })
}

func globMatchesAny(_ g: String, _ names: [String]) -> Bool {
  let last = g.split(separator: "/").last.map(String.init) ?? g
  if last.hasPrefix("!") { return false }
  if last.isEmpty || last == "**" { return true }
  guard let re = globRegex(last) else { return true }
  return names.contains { found(re, $0) }
}

// MARK: Guard rules

func guardRule(_ name: String, _ action: String, _ reason: String, describe: String? = nil, field: String? = nil) -> Rule {
  Rule(name: name, tool: ci(".*"), field: field, patterns: [], notPattern: nil, maxKeys: [], maxLimit: nil,
       action: action, reason: reason.isEmpty ? name : reason, describe: describe.map { ["*": $0] } ?? [:],
       amount: nil, liveFlag: nil, alwaysAsk: action == "auth")
}

let gShellSecrets = guardRule("guard-shell-secrets", "block", "reading passkey's signing key or approval record from the shell")
let gFiles = guardRule("guard-shell-files", "block", "changing or removing passkey from the shell (run it yourself in a terminal)")
let gKill = guardRule("guard-kill", "block", "stopping passkey from the shell")
let gSettings = guardRule("guard-settings-shell", "auth", "",
                          describe: "change Claude Code settings, which can turn passkey off: {value}")
let gSearch = guardRule("guard-search-secrets", "block", "searching passkey's secrets")
let gMcpFiles = guardRule("guard-mcp-files", "block", "changing passkey's files or reading its secrets through an MCP tool")
let gMcpSettings = guardRule("guard-mcp-settings", "auth", "",
                             describe: "change Claude Code settings through {tool}, which can turn passkey off")
let gParse = guardRule("guard-shell-parse", "block", "a command or input nested too deeply to check")
let gEditFiles = guardRule("guard-edit-files", "block", "editing the installed passkey files")
let gReadSecrets = guardRule("guard-read-secrets", "block", "reading passkey's signing key or approval record")
let gEditSettings = guardRule("guard-settings-edit", "auth", "",
                              describe: "edit Claude Code settings ({value}), which can turn passkey off", field: "file_path")

// MARK: Shell parsing
// A small reader for the parts of sh/bash/zsh syntax that decide what a command touches. It does
// not run anything. Anything it cannot know (command output, unset variables) is marked unknown.

struct SWord {
  var text = ""
  var glob = false, unknownVar = false, sub = false, quoted = false, split = false, plusEq = false
  var eqAt: Int? = nil
  var unknown: Bool { sub || unknownVar }
  var assignName: String? { eqAt.map { String(text.prefix(plusEq ? $0 - 1 : $0)) } }
  var assignValue: String { eqAt.map { String(text.dropFirst($0 + 1)) } ?? "" }
}

func word(_ t: String, like w: SWord = SWord()) -> SWord { var x = w; x.text = t; x.eqAt = nil; x.split = false; return x }
func unknownWord() -> SWord { var w = SWord(); w.unknownVar = true; return w }

struct SCmd {
  var words: [SWord] = []
  var redirs: [(op: String, target: SWord)] = []
  var heredocs: [String] = []
  var herestrings: [SWord] = []
  var assigns: [SWord] = []
  var pipeIn = false
  var stdinUnknown = false
  var isEmpty: Bool { words.isEmpty && redirs.isEmpty && assigns.isEmpty && heredocs.isEmpty }
}

// programs that only print or search their arguments, with no option that runs one (not rg --pre, man -P, less)
let textVerbs: Set<String> = ["echo", "printf", "cat", "grep", "egrep", "fgrep", "head", "tail"]
let shellKeywords: Set<String> = ["if", "then", "else", "elif", "fi", "do", "done", "while", "until", "!", "{", "}",
                                  "esac", "function", "coproc"]
let reName = try! NSRegularExpression(pattern: "^[A-Za-z_][A-Za-z0-9_]*$")
let reBraceVar = try! NSRegularExpression(pattern: "^([A-Za-z_][A-Za-z0-9_]*)(:?[-=])(.*)$", options: [.dotMatchesLineSeparators])
let wordStops: Set<Character> = [" ", "\t", "\r", "\n", ";", "&", "|", "(", ")", "<", ">"]

func groups(_ re: NSRegularExpression, _ s: String) -> [String]? {
  guard let m = re.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)) else { return nil }
  return (0..<m.numberOfRanges).map { k in Range(m.range(at: k), in: s).map { String(s[$0]) } ?? "" }
}

func captures(_ re: NSRegularExpression, _ s: String, _ group: Int) -> [String] {
  re.matches(in: s, range: NSRange(s.startIndex..., in: s)).compactMap { m in
    Range(m.range(at: group), in: s).map { String(s[$0]) }
  }
}

func isDigits(_ s: String) -> Bool { !s.isEmpty && s.allSatisfy { $0.isASCII && $0.isNumber } }

final class ShellParser {
  let ch: [Character]
  var i = 0
  var vars: [String: String]
  var unknownNames: Set<String>
  var subs: [SCmd] = []
  var tooDeep = false
  var nest: Int
  let cwd: String?

  init(_ src: String, vars: [String: String], unknown: Set<String>, level: Int, cwd: String?) {
    ch = src.unicodeScalars.map(Character.init); self.vars = vars; unknownNames = unknown; nest = level; self.cwd = cwd
  }

  func parse() -> [SCmd] { parseList(stop: nil) }

  // Command substitution in backticks runs in a subshell: its own parser, same variables.
  func child(_ src: String) -> [SCmd] {
    let p = ShellParser(src, vars: vars, unknown: unknownNames, level: nest + 1, cwd: cwd)
    let cmds = p.parseList(stop: nil)
    if p.tooDeep { tooDeep = true }
    return cmds + p.subs
  }

  // Finds the substitutions inside text that the shell expands but does not split into commands
  // (heredoc bodies, ${...} bodies).
  func scan(_ s: String) {
    let p = ShellParser(s, vars: vars, unknown: unknownNames, level: nest + 1, cwd: cwd)
    while p.i < p.ch.count && !p.tooDeep {
      let c = p.ch[p.i]
      var w = SWord()
      if c == "\\" { p.i += 2; continue }
      if c == "$" { p.i += 1; p.dollar(&w, inDouble: true); continue }
      if c == "`" { p.i += 1; p.backtick(&w); continue }
      p.i += 1
    }
    subs += p.subs
    if p.tooDeep { tooDeep = true }
  }

  func setVar(_ name: String, _ value: String?) {
    if let v = value { vars[name] = v; unknownNames.remove(name) } else { vars[name] = nil; unknownNames.insert(name) }
  }

  func assign(_ w: SWord) {
    guard let n = w.assignName, !n.isEmpty else { return }
    if w.plusEq {
      setVar(n, w.unknown ? nil : lookup(n).map { $0 + w.assignValue })
    } else {
      setVar(n, w.unknown ? nil : w.assignValue)
    }
  }

  // Variables a command sets, so later words expand to what the shell would use.
  func record(_ c: SCmd) {
    if c.words.isEmpty { c.assigns.forEach(assign); return }
    var ws = c.words[...]
    while let f = ws.first, !f.quoted, shellKeywords.contains(f.text) { ws = ws.dropFirst() }
    guard let v = ws.first?.text else { c.assigns.forEach(assign); return }
    let rest = Array(ws.dropFirst())
    switch v {
    case "export", "declare", "local", "typeset", "readonly": rest.filter { $0.eqAt != nil }.forEach(assign)
    case "for", "select": if let n = rest.first?.text { setVar(n, nil) }
    case "read", "mapfile", "readarray", "getopts": rest.filter { !$0.text.hasPrefix("-") }.forEach { setVar($0.text, nil) }
    case "printf":
      if let k = rest.firstIndex(where: { $0.text == "-v" }), k + 1 < rest.count { setVar(rest[k + 1].text, nil) }
    case "unset": rest.filter { !$0.text.hasPrefix("-") }.forEach { setVar($0.text, "") }
    default: break
    }
  }

  func parseList(stop: Character?) -> [SCmd] {
    nest += 1
    defer { nest -= 1 }
    if nest > 64 { tooDeep = true; i = ch.count; return [] }
    var out: [SCmd] = []
    var cur = SCmd()
    var pending: [(cmd: Int?, delim: String, strip: Bool, quoted: Bool)] = []
    var pipeNext = false

    func finish() {
      if !cur.isEmpty {
        record(cur)
        out.append(cur)
        for k in pending.indices where pending[k].cmd == nil { pending[k].cmd = out.count - 1 }
      }
      cur = SCmd()
      cur.pipeIn = pipeNext
      pipeNext = false
    }

    func readBodies() {
      for h in pending {
        var body = ""
        while i < ch.count {
          var line = ""
          while i < ch.count && ch[i] != "\n" { line.append(ch[i]); i += 1 }
          if i < ch.count { i += 1 }
          let cmp = h.strip ? String(line.drop(while: { $0 == "\t" })) : line
          if cmp == h.delim { break }
          body += line + "\n"
        }
        if !h.quoted { scan(body) }
        if let k = h.cmd, k < out.count { out[k].heredocs.append(body) }
      }
      pending = []
    }

    func redirect() {
      let rest = String(ch[i..<min(i + 3, ch.count)])
      var op = ""
      for o in ["<<<", "<<-", "<<", "<&", "<>", ">>", ">|", ">&", "<", ">"] where rest.hasPrefix(o) { op = o; break }
      i += op.count
      while i < ch.count && (ch[i] == " " || ch[i] == "\t") { i += 1 }
      if op == "<<<" {
        let w = readWord()
        cur.heredocs.append(w.text)
        cur.herestrings.append(w)
        if w.unknown { cur.stdinUnknown = true }
        return
      }
      if op == "<<" || op == "<<-" {
        let w = readWord(noExpand: true)
        pending.append((nil, w.text, op == "<<-", w.quoted))
        cur.redirs.append((op, w))
        return
      }
      let t = readWord()
      if (op == ">&" || op == "<&") && !t.unknown && (t.text == "-" || isDigits(t.text)) { return }
      if op == "<" || op == "<&" || op == "<>" { cur.stdinUnknown = true }
      cur.redirs.append((op, t))
    }

    while i < ch.count && !tooDeep {
      let c = ch[i]
      let next: Character? = i + 1 < ch.count ? ch[i + 1] : nil
      if c == " " || c == "\t" || c == "\r" { i += 1; continue }
      if c == "\\" && next == "\n" { i += 2; continue }
      if c == "\n" { i += 1; finish(); readBodies(); continue }
      if c == "#" { while i < ch.count && ch[i] != "\n" { i += 1 }; continue }
      if let s = stop, c == s { i += 1; finish(); return out }
      if c == ")" { i += 1; finish(); continue }
      if c == "(" { i += 1; finish(); out += parseList(stop: ")"); continue }
      if c == ";" {
        i += 1
        while i < ch.count && (ch[i] == ";" || ch[i] == "&") { i += 1 }
        finish(); continue
      }
      if c == "|" {
        if next == "|" { i += 2; finish(); continue }
        i += next == "&" ? 2 : 1
        pipeNext = true; finish(); continue
      }
      if c == "&" {
        if next == "&" { i += 2; finish(); continue }
        if next == ">" { i += 1; redirect(); continue }
        i += 1; finish(); continue
      }
      if c == "<" || c == ">" {
        if next == "(" {
          i += 2
          subs += parseList(stop: ")")
          // the file it names holds command output, which the guard cannot see
          var fd = word("/dev/fd/63"); fd.sub = true
          cur.words.append(fd)
          continue
        }
        redirect(); continue
      }
      let w = readWord()
      // "2>" and "3<": the digits name a file descriptor, not a word
      if !w.quoted && !w.unknown && isDigits(w.text), i < ch.count, ch[i] == "<" || ch[i] == ">" { continue }
      if w.eqAt != nil && cur.words.isEmpty { cur.assigns.append(w); continue }
      if w.split && !w.unknown && w.eqAt == nil {
        cur.words += w.text.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "\n" }).map { word(String($0), like: w) }
      } else {
        cur.words.append(w)
      }
    }
    finish()
    readBodies()
    return out
  }

  func readWord(noExpand: Bool = false) -> SWord {
    var w = SWord()
    var nameOK = true
    while i < ch.count {
      let c = ch[i]
      if c == "(" && !noExpand && !w.text.isEmpty {
        let next: Character = i + 1 < ch.count ? ch[i + 1] : " "
        if w.text == "=" && !w.quoted && !w.unknown {
          // zsh =(cmd): a temporary file that holds the command's output
          i += 1
          subs += parseList(stop: ")")
          w.text = "/dev/fd/63"; w.sub = true
          continue
        }
        let assignment = w.eqAt != nil && w.eqAt! == w.text.count - 1
        if next != ")" && !assignment {
          // an extended glob such as ?(a|b) or @(x): one word, read as a pattern the guard cannot match
          var depth = 0
          while i < ch.count {
            let p = ch[i]
            if p == "\\" && i + 1 < ch.count { w.text.append(p); w.text.append(ch[i + 1]); i += 2; continue }
            if p == "(" { depth += 1 } else if p == ")" { depth -= 1 }
            w.text.append(p); i += 1
            if depth == 0 { break }
          }
          w.glob = true; nameOK = false
          continue
        }
      }
      if wordStops.contains(c) { break }
      switch c {
      case "\\":
        if i + 1 < ch.count {
          if ch[i + 1] == "\n" { i += 2; continue }
          w.text.append(ch[i + 1]); w.quoted = true; i += 2
        } else { i += 1 }
        nameOK = false
      case "'":
        i += 1
        while i < ch.count && ch[i] != "'" { w.text.append(ch[i]); i += 1 }
        i += 1; w.quoted = true; nameOK = false
      case "\"":
        i += 1; readDouble(&w, noExpand: noExpand); w.quoted = true; nameOK = false
      case "$" where !noExpand:
        i += 1; dollar(&w, inDouble: false); nameOK = false
      case "`" where !noExpand:
        i += 1; backtick(&w); nameOK = false
      case "~" where (w.text.isEmpty && !w.quoted && !w.unknown)
                  || (w.eqAt != nil && (w.text.count == w.eqAt! + 1 || w.text.last == ":")):
        let nx: Character = i + 1 < ch.count ? ch[i + 1] : " "
        nameOK = false
        if nx == "/" || nx == ":" || wordStops.contains(nx) { w.text += realHome; i += 1; continue }
        if nx == "+" || nx == "-" {
          // ~+ and ~- are the current and previous folder
          w.unknownVar = true; i += 2; continue
        }
        // ~name is that user's home folder
        var j = i + 1, user = ""
        while j < ch.count, ch[j].isASCII, ch[j].isLetter || ch[j].isNumber || "._-".contains(ch[j]) { user.append(ch[j]); j += 1 }
        let after: Character = j < ch.count ? ch[j] : " "
        if !user.isEmpty && (after == "/" || after == ":" || wordStops.contains(after)) {
          if user == NSUserName() { w.text += realHome; i = j; continue }
          if let pw = getpwnam(user), let d = pw.pointee.pw_dir { w.text += String(cString: d); i = j; continue }
        }
        w.text.append("~"); i += 1
      case "=" where w.eqAt == nil && nameOK && !w.text.isEmpty:
        if w.text.hasSuffix("+") { w.plusEq = true }
        w.eqAt = w.text.count
        w.text.append("="); i += 1
      case "*", "?", "[", "{", "}":
        w.glob = true; w.text.append(c); i += 1; nameOK = false
      default:
        if nameOK {
          let okChar = c == "_" || (c.isASCII && c.isLetter) || (c.isASCII && c.isNumber && !w.text.isEmpty)
            || (c == "+" && i + 1 < ch.count && ch[i + 1] == "=")
          if !okChar { nameOK = false }
        }
        w.text.append(c); i += 1
      }
    }
    return w
  }

  func readDouble(_ w: inout SWord, noExpand: Bool) {
    while i < ch.count && ch[i] != "\"" {
      let c = ch[i]
      if c == "\\" && i + 1 < ch.count {
        let d = ch[i + 1]
        if d == "\n" { i += 2; continue }
        if "$`\"\\".contains(d) { w.text.append(d) } else { w.text.append("\\"); w.text.append(d) }
        i += 2; continue
      }
      if c == "$" && !noExpand { i += 1; dollar(&w, inDouble: true); continue }
      if c == "`" && !noExpand { i += 1; backtick(&w); continue }
      w.text.append(c); i += 1
    }
    i += 1
  }

  func lookup(_ n: String) -> String? {
    if let v = vars[n] { return v }
    if unknownNames.contains(n) { return nil }
    if n == "HOME" { return realHome }
    // the folder can change between commands (cd), so $PWD is not known
    if n == "PWD" || n == "OLDPWD" { return nil }
    return env[n]
  }

  func put(_ w: inout SWord, _ v: String?, _ inDouble: Bool) {
    guard let v = v else { w.unknownVar = true; return }
    w.text += v
    if !inDouble {
      if v.contains(where: { "*?[".contains($0) }) { w.glob = true }
      if v.contains(where: { $0 == " " || $0 == "\t" || $0 == "\n" }) { w.split = true }
    }
  }

  func dollar(_ w: inout SWord, inDouble: Bool) {
    guard i < ch.count else { w.text += "$"; return }
    let c = ch[i]
    if c == "(" {
      if i + 1 < ch.count && ch[i + 1] == "(" { i += 2; arith(); w.text += "0"; return }
      i += 1
      subs += parseList(stop: ")")
      w.sub = true
      return
    }
    if c == "{" {
      i += 1
      var depth = 1, body = ""
      // quotes and backslashes inside ${...} hide braces, as in ${x:-'}'}
      while i < ch.count {
        let b = ch[i]
        if b == "\\" && i + 1 < ch.count { body.append(b); body.append(ch[i + 1]); i += 2; continue }
        if b == "'" && !inDouble {
          body.append(b); i += 1
          while i < ch.count && ch[i] != "'" { body.append(ch[i]); i += 1 }
          if i < ch.count { body.append(ch[i]); i += 1 }
          continue
        }
        if b == "\"" {
          body.append(b); i += 1
          while i < ch.count && ch[i] != "\"" {
            if ch[i] == "\\" && i + 1 < ch.count { body.append(ch[i]); i += 1 }
            body.append(ch[i]); i += 1
          }
          if i < ch.count { body.append(ch[i]); i += 1 }
          continue
        }
        if b == "{" { depth += 1 } else if b == "}" { depth -= 1; if depth == 0 { break } }
        body.append(b); i += 1
      }
      i += 1
      if body.contains("$") || body.contains("`") { scan(body) }
      if fullMatch(reName, body) { put(&w, lookup(body), inDouble); return }
      if let g = groups(reBraceVar, body) {
        let name = g[1], op = g[2], def = g[3]
        var result: String? = nil
        if let v = lookup(name), !(v.isEmpty && op.hasPrefix(":")) { result = v }
        else if !def.contains("$") && !def.contains("`") {
          result = def.filter { $0 != "'" && $0 != "\"" && $0 != "\\" }
          if op.hasSuffix("=") { setVar(name, result) }
        }
        put(&w, result, inDouble)
        return
      }
      w.unknownVar = true
      return
    }
    if c == "'" && !inDouble { i += 1; ansiC(&w); return }
    if c == "\"" && !inDouble { return }
    if c == "_" || (c.isASCII && c.isLetter) {
      var name = ""
      while i < ch.count, ch[i] == "_" || (ch[i].isASCII && (ch[i].isLetter || ch[i].isNumber)) { name.append(ch[i]); i += 1 }
      put(&w, lookup(name), inDouble)
      return
    }
    if (c.isASCII && c.isNumber) || "@*#?$!-".contains(c) { i += 1; w.unknownVar = true; return }
    w.text += "$"
  }

  // $'...' with its escapes decoded, so $'\x72m' reads as rm.
  func ansiC(_ w: inout SWord) {
    while i < ch.count && ch[i] != "'" {
      var c = ch[i]
      guard c == "\\", i + 1 < ch.count else { w.text.append(c); i += 1; continue }
      i += 1; c = ch[i]
      switch c {
      case "n": w.text += "\n"; i += 1
      case "t": w.text += "\t"; i += 1
      case "r": w.text += "\r"; i += 1
      case "a": w.text += "\u{7}"; i += 1
      case "b": w.text += "\u{8}"; i += 1
      case "e", "E": w.text += "\u{1b}"; i += 1
      case "f": w.text += "\u{c}"; i += 1
      case "v": w.text += "\u{b}"; i += 1
      case "x", "u", "U":
        let maxN = c == "x" ? 2 : (c == "u" ? 4 : 8)
        i += 1
        var hex = ""
        while hex.count < maxN, i < ch.count, ch[i].isHexDigit { hex.append(ch[i]); i += 1 }
        if let v = UInt32(hex, radix: 16), let s = Unicode.Scalar(v) { w.text.append(Character(s)) }
        else { w.text += "\\" + String(c) + hex }
      case "0"..."7":
        var oct = ""
        while oct.count < 3, i < ch.count, ("0"..."7").contains(ch[i]) { oct.append(ch[i]); i += 1 }
        if let v = UInt32(oct, radix: 8), let s = Unicode.Scalar(v) { w.text.append(Character(s)) }
      case "c": i += 1; if i < ch.count { i += 1 }
      default: w.text.append(c); i += 1
      }
    }
    i += 1
    w.quoted = true
  }

  func arith() {
    var depth = 2
    while i < ch.count && depth > 0 {
      let c = ch[i]
      if c == "$" && i + 1 < ch.count && ch[i + 1] == "(" && !(i + 2 < ch.count && ch[i + 2] == "(") {
        i += 2; subs += parseList(stop: ")"); continue
      }
      if c == "`" { i += 1; var w = SWord(); backtick(&w); continue }
      if c == "(" { depth += 1 } else if c == ")" { depth -= 1 }
      i += 1
    }
  }

  func backtick(_ w: inout SWord) {
    var body = ""
    while i < ch.count && ch[i] != "`" {
      if ch[i] == "\\" && i + 1 < ch.count && "`$\\".contains(ch[i + 1]) { body.append(ch[i + 1]); i += 2; continue }
      body.append(ch[i]); i += 1
    }
    i += 1
    subs += child(body)
    w.sub = true
  }
}

// MARK: Shell guard

let reTxtSecret = ci(#"passkey/+(\./+)*state\b|\bwindow\.key\b"#)
let reTxtPasskey = ci(#"\.claude/+(\./+)*passkey\b|/usr/local/(etc|libexec)/+passkey\b"#)
let reTxtSettings = ci(#"\.claude/+(\./+)*settings(\.local)?\.json"#)
let reCodeSecret = ci(#"passkey\W{0,12}state|window\.key|approval\.json"#)
let reWritey = ci(#"rmsync|rm_rf|rm_r\b|rm_f\b|fileutils|\brm\s*\(|write|dump|unlink|remove|rmtree|rename|replace|truncate|chmod|chown|symlink|copy|move|mkdir|makedirs|system|subprocess|popen|spawn|exec|child_process|shutil|delete|\bdel\b|\bkill\b|open\s*\([^)]*,\s*['"][wax+]|\bsed\b|\btee\b|\brm\b|\bmv\b|\bcp\b"#)
// code that deletes or moves the .claude folder itself, with passkey in it
let reDestroyClaude = ci(#"(rmtree|rm_rf|rm_r\b|rmsync|\brm\b|delete|remove|unlink|trash|rename|move|\bmv\b)[\s\S]*\.claude(?![\w./-])|\.claude(?![\w./-])[\s\S]*(rmtree|rm_rf|rm_r\b|rmsync|\brm\b|delete|remove|unlink|trash|rename|move|\bmv\b)"#)
let reZshMapfile = ci(#"\bmapfile\[([^\]]+)\]"#)
let reDoShell = ci(#"do\s+shell\s+script\s+"((?:[^"\\]|\\.)*)""#)
let reVimWrite = ci(#"(?:^|[|:\s])(?:w|write|wq|x|xit|sav|saveas|up|update)!?\s+(\S+)"#)
let promptRunners: Set<String> = ["make", "gmake", "npm", "yarn", "pnpm", "npx", "pnpx", "bunx", "ssh", "mosh", "tmux",
                                  "screen", "at", "batch", "crontab", "just"]
let uploaders: Set<String> = ["aws", "rclone", "gsutil", "gcloud", "azcopy", "s3cmd", "restic", "borg", "kopia", "duplicity"]
let gitTreeOps: Set<String> = ["reset", "clean", "checkout", "switch", "restore", "pull", "merge", "rebase", "stash", "am",
  "apply", "cherry-pick", "revert", "worktree", "read-tree", "checkout-index", "filter-branch", "filter-repo", "mv", "rm",
  "submodule", "sparse-checkout", "bisect", "init", "clone"]
let reHomeClaude = ci(homeDir + #"\.claude(/|$)"#)
let reAwkWritey = ci(#"system|>|\||getline|close"#)
let reSedWrite = ci(#"[wW][ \t]+([^;\n}]+)"#)
let reSedExec = ci(#"(^|[;\n{])\s*e[ \t]+([^;\n}]+)"#)
let reInterp = ci(#"^(python[0-9.]*|pypy[0-9.]*|node|nodejs|deno|bun|perl[0-9.]*|ruby|irb|php|swift|osascript|lua[0-9.]*|luajit|tclsh|wish|rscript|julia|elixir|pwsh|powershell|jshell|groovy|kotlin|scala|awk|gawk|mawk|nawk)$"#)

let metaVerbs: Set<String> = ["ls", "stat", "du", "test", "[", "[[", "realpath", "readlink", "dirname", "basename",
  "echo", "printf", "pwd", "popd", "file", "wc", "for", "select", "case", "exit", "return", "true", "false", ":",
  "type", "which", "whence", "hash", "set", "shift", "export", "declare", "local", "typeset", "readonly", "unset",
  "read", "wait", "jobs", "sleep", "date", "whoami", "id", "uname", "hostname", "shopt", "umask", "getopts",
  "mapfile", "readarray", "break", "continue"]
let signalVerbs: Set<String> = ["kill", "pkill", "killall", "launchctl"]
let shellVerbs: Set<String> = ["sh", "bash", "zsh", "dash", "ksh", "mksh", "fish", "tcsh", "csh"]
let gitReadOnly: Set<String> = ["status", "log", "diff", "show", "branch", "rev-parse", "ls-files", "ls-tree", "grep",
  "blame", "remote", "fetch", "describe", "tag", "shortlog", "cat-file", "reflog", "rev-list", "symbolic-ref",
  "for-each-ref", "help", "version", "add", "commit", "push", "range-diff", "whatchanged", "count-objects"]

struct Args {
  var flags: [String] = []
  var values: [String: [SWord]] = [:]
  var pos: [SWord] = []
  func has(_ short: Character?, _ long: [String] = []) -> Bool {
    flags.contains { f in
      if long.contains(f) { return true }
      guard let s = short, f.hasPrefix("-"), !f.hasPrefix("--") else { return false }
      return f.dropFirst().contains(s)
    }
  }
  func value(_ names: String...) -> SWord? { names.compactMap { values[$0]?.last }.first }
}

func parseArgs(_ a: [SWord], valued: Set<String> = []) -> Args {
  var r = Args()
  var k = 0, done = false
  while k < a.count {
    let w = a[k], t = w.text
    if done || w.unknown || !t.hasPrefix("-") || t == "-" { r.pos.append(w); k += 1; continue }
    if t == "--" { done = true; k += 1; continue }
    if t.hasPrefix("--"), let eq = t.firstIndex(of: "=") {
      let f = String(t[..<eq])
      r.flags.append(f)
      r.values[f, default: []].append(word(String(t[t.index(after: eq)...]), like: w))
      k += 1; continue
    }
    r.flags.append(t)
    if valued.contains(t) {
      if k + 1 < a.count { r.values[t, default: []].append(a[k + 1]) }
      k += 2; continue
    }
    if !t.hasPrefix("--"), t.count > 2, let f = valued.first(where: { $0.count == 2 && !$0.hasPrefix("--") && t.hasPrefix($0) }) {
      r.values[f, default: []].append(word(String(t.dropFirst(2)), like: w))
    }
    k += 1
  }
  return r
}

final class ShellGuard {
  var hits: [Rule] = []
  var indirect = false, mutating = false, cwdUnknown = false, signal = false, opaque = false
  var refLevel = 0
  var cwds: [String] = [eventCwd]
  var depth = 0
  var lines: [String] = []
  var vars: [String: String] = [:]
  var unknownNames = Set<String>()
  var mentionsPasskey = false
  var stdinProgram = false
  var findsPasskey = false
  var aliases: [String: String] = [:]
  var work = 0
  var cmdLines: [String] = []

  func hit(_ r: Rule) { if !hits.contains(where: { $0.name == r.name }) { hits.append(r) } }

  func run(_ src: String) {
    // zsh's $mapfile[path] reads the file at path
    for m in captures(reZshMapfile, src, 1) {
      let path = word(m.filter { $0 != "'" && $0 != "\"" })
      noteWord(path); read(path)
    }
    analyze(src)
    // a pgrep that finds passkey, feeding a kill in the same command
    if findsPasskey && signal { hit(gKill) }
    // Code piped into an interpreter or shell is not visible as words, so the whole command is
    // checked the way inline code is.
    if stdinProgram {
      if found(reCodeSecret, src) { hit(gShellSecrets) }
      let lower = src.lowercased()
      let claude = lower.contains(".claude") || src.contains(userDir) || found(reTxtPasskey, src)
      if claude && lower.contains("passkey") { hit(gFiles) }
      else if claude && lower.contains("settings") { hit(gSettings) }
      indirect = true; mutating = true
    }
    // A command built from parts the guard cannot see (command output, unset variables) that also
    // names passkey's files: treat it as touching them.
    if indirect && refLevel >= 3 { hit(gShellSecrets) }
    if indirect && mutating && refLevel >= 2 { hit(gFiles) }
    else if indirect && mutating && refLevel >= 1 { hit(gSettings) }
  }

  func analyze(_ src: String) {
    depth += 1
    defer { depth -= 1 }
    if depth > 8 || src.count > 1_000_000 { hit(gParse); return }
    if src.range(of: "passkey", options: .caseInsensitive) != nil { mentionsPasskey = true }
    let p = ShellParser(src, vars: vars, unknown: unknownNames, level: 0,
                        cwd: cwds.count == 1 && !cwdUnknown ? cwds[0] : nil)
    let cmds = p.parse()
    vars = p.vars; unknownNames = p.unknownNames
    if p.tooDeep { hit(gParse); return }
    for c in cmds + p.subs { command(c) }
  }

  func command(_ c0: SCmd) {
    work += 1
    if work > 20000 { hit(gParse); return }
    var c = c0
    while let f = c.words.first, !f.quoted, shellKeywords.contains(f.text) {
      c.words.removeFirst()
      // `function name {`: the name is not a command
      if f.text == "function", !c.words.isEmpty { c.words.removeFirst() }
    }
    lines.append((c.assigns + c.words).map { $0.text }.joined(separator: " "))
    for w in c.assigns + c.words { noteWord(w) }
    for w in c.herestrings { noteWord(w); noteValue(w) }
    var stored = c.assigns
    if let f = c.words.first, !f.quoted, ["export", "declare", "typeset", "local", "readonly", "env", "sudo"].contains(f.text) {
      stored += c.words.dropFirst().filter { $0.eqAt != nil }
    }
    for w in stored {
      noteValue(word(w.assignValue, like: w))
      // a different config folder starts Claude Code without passkey's hook
      if w.assignName == "CLAUDE_CONFIG_DIR" { hit(gSettings) }
    }
    for r in c.redirs { noteWord(r.target); redirect(r.op, r.target) }
    var words = unwrap(c.words)
    if let f = words.first, !f.quoted, !f.unknown, let v = aliases[f.text] {
      words = v.split(whereSeparator: { $0 == " " || $0 == "\t" }).map { word(String($0)) } + words.dropFirst()
    }
    guard let first = words.first else { return }
    cmdLines.append(commandLine(words, assigns: c.assigns))
    // a program run by its path could be anything, including a kill
    if first.text.contains("/") { opaque = true }
    if first.unknown {
      indirect = true; mutating = true; opaque = true
      for w in words.dropFirst() { read(w) }
      return
    }
    let verb = (first.text as NSString).lastPathComponent.lowercased()
    dispatch(verb, Array(words.dropFirst()), c)
  }

  // One command as a preset rule reads it. Text that only describes something (a commit message, an
  // echo, a grep pattern, a PR body) is left out, so naming a push in it is not running one.
  // Only the words after the subcommand are left out: variable assignments, git's own options
  // (-c core.editor=...) and every other command keep all their words, so an ssh to a host that
  // runs a push, or an editor set to a push, still counts.
  func commandLine(_ ws: [SWord], assigns: [SWord]) -> String {
    let lead = assigns.map { $0.text }
    guard let f = ws.first, !f.unknown else { return (lead + ws.map { $0.text }).joined(separator: " ") }
    let verb = (f.text as NSString).lastPathComponent.lowercased()
    var talks = textVerbs.contains(verb)
    var from = 1
    if !talks, verb == "git" || verb == "gh" {
      let skip: Set<String> = ["-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env", "-R", "--repo"]
      var k = 1
      while k < ws.count, ws[k].text.hasPrefix("-"), !ws[k].unknown { k += skip.contains(ws[k].text) ? 2 : 1 }
      if k < ws.count, !ws[k].unknown {
        let sub = ws[k].text
        from = k + 1
        if verb == "git" { talks = ["commit", "tag", "merge", "notes", "stash", "revert", "cherry-pick"].contains(sub) }
        else if (sub == "pr" || sub == "issue"), k + 1 < ws.count, !ws[k + 1].unknown {
          talks = ["create", "edit", "comment", "review", "close", "reopen"].contains(ws[k + 1].text)
          from = k + 2
        }
      }
    }
    let body = ws.enumerated().map { n, w in
      talks && n >= from && !w.unknown && w.text.contains(where: { $0.isWhitespace }) ? "<text>" : w.text
    }
    return (lead + body).joined(separator: " ")
  }

  // How strongly a word points at passkey: 3 its secrets, 2 its files, 1 Claude Code settings.
  func noteWord(_ w: SWord) {
    let t = w.text
    guard !t.contains(where: { $0.isWhitespace }) else { return }
    var lvl = 0
    if found(reTxtSecret, t) { lvl = 3 } else if found(reTxtPasskey, t) { lvl = 2 } else if found(reTxtSettings, t) { lvl = 1 }
    if w.unknown {
      if found(reInClaude, t) { lvl = max(lvl, 2) }
      // ~/$d/passkey/...: the unknown part may be .claude
      let lt = t.lowercased()
      if lt.contains("/passkey/") || lt.hasSuffix("/passkey") {
        if t.hasPrefix(realHome) || lt.contains(".claude") || lt.hasPrefix("/passkey") { lvl = max(lvl, 2) }
      }
    } else if let c = classes(w) {
      if c.inSecret { lvl = 3 }
      else if c.inPasskey || (c.inClaude && c.holdsPasskey) { lvl = max(lvl, 2) }
      else if c.isSettings { lvl = max(lvl, 1) }
    }
    refLevel = max(refLevel, lvl)
  }

  // A value kept for later (a variable, a here-string) that names passkey's folders, even in part.
  func noteValue(_ w: SWord) {
    if w.unknown { return }
    let t = w.text.lowercased()
    var lvl = 0
    if t.contains("passkey/state") || t.contains("window.key") { lvl = 3 }
    else if t.contains(".claude/passkey") { lvl = 2 }
    else if t == ".claude" || t == ".claude/" || t.hasSuffix("/.claude") || t.hasSuffix("/.claude/") { lvl = 2 }
    refLevel = max(refLevel, lvl)
  }

  // The absolute path a word names, from each folder the command could be in.
  func resolved(_ w: SWord) -> [String]? {
    if w.unknown || w.glob { return nil }
    if w.text.hasPrefix("/") || w.text.hasPrefix("~") { return [lexicalPath(w.text)] }
    if cwdUnknown { return nil }
    return cwds.map { d in
      let saved = eventCwd; eventCwd = d
      defer { eventCwd = saved }
      return lexicalPath(w.text)
    }
  }

  // Whether a kill or pgrep argument names passkey: as text, or as the pattern or glob it is.
  func targetsPasskey(_ verb: String, _ w: SWord) -> Bool {
    if w.unknown { return false }
    let t = w.text
    if t.lowercased().contains("passkey") || t == "hook" { return true }
    if t.isEmpty || t.hasPrefix("-") || isDigits(t) { return false }
    let names = ["passkey", "passkey hook", "/usr/local/bin/passkey hook", "/.claude/passkey/bin/passkey hook"]
    if ["pkill", "pgrep", "killall"].contains(verb), let re = try? NSRegularExpression(pattern: t, options: [.caseInsensitive]),
       names.contains(where: { found(re, $0) }) { return true }
    if t.contains(where: { "*?[".contains($0) }), let re = globRegex(t), names.contains(where: { fullMatch(re, $0) }) { return true }
    return false
  }

  func classes(_ w: SWord) -> PathClass? {
    if w.unknown { return nil }
    let t = w.text
    if t.isEmpty { return PathClass() }
    if w.glob {
      if !t.hasPrefix("/") && cwdUnknown { return nil }
      return globClass(t, cwds: cwds)
    }
    if t.hasPrefix("/") || t.hasPrefix("~") { return classify(t) }
    if cwdUnknown { return nil }
    var c = PathClass()
    for d in cwds {
      let saved = eventCwd; eventCwd = d
      c.merge(classify(t))
      eventCwd = saved
    }
    return c
  }

  func cwdClass() -> PathClass? {
    if cwdUnknown { return nil }
    var c = PathClass()
    for d in cwds { c.merge(classify(d)) }
    return c
  }

  func write(_ w: SWord) {
    mutating = true
    guard let c = classes(w) else { indirect = true; return }
    if c.inPasskey { hit(gFiles) } else if c.isSettings { hit(gSettings) }
  }

  func destroy(_ w: SWord) {
    mutating = true
    guard let c = classes(w) else { indirect = true; return }
    if c.inPasskey || c.holdsPasskey { hit(gFiles) }
    if c.isSettings || c.holdsSettings { hit(gSettings) }
  }

  func read(_ w: SWord) {
    guard let c = classes(w) else { indirect = true; return }
    if c.inSecret { hit(gShellSecrets) }
  }

  func attr(_ w: SWord) {
    mutating = true
    guard let c = classes(w) else { indirect = true; return }
    if c.inPasskey || (c.inClaude && c.holdsPasskey) { hit(gFiles) } else if c.isSettings { hit(gSettings) }
  }

  func redirect(_ op: String, _ t: SWord) {
    if !t.unknown && (["/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty"].contains(t.text) || t.text.hasPrefix("/dev/fd/")) {
      return
    }
    switch op {
    case "<": read(t)
    case "<&", "<<", "<<-": return
    default: write(t)
    }
  }

  // Index of the first word after a run of flags. `valued` flags take the next word too.
  func skipFlags(_ ws: [SWord], from: Int, valued: Set<String> = []) -> Int {
    var k = from
    while k < ws.count {
      let t = ws[k].text
      if ws[k].unknown { return k }
      if t == "--" { return k + 1 }
      if !t.hasPrefix("-") || t == "-" { return k }
      k += valued.contains(t) ? 2 : 1
    }
    return k
  }

  // Strips commands that run another command (sudo, env, nohup, timeout...) to the one they run.
  func unwrap(_ ws0: [SWord]) -> [SWord] {
    var ws = ws0
    var rounds = 0
    while let f = ws.first, !f.unknown, rounds < 32 {
      rounds += 1
      let v = (f.text as NSString).lastPathComponent.lowercased()
      var k = 1
      switch v {
      case "env":
        while k < ws.count {
          let w = ws[k], t = w.text
          if w.unknown { break }
          if t == "-S" || t == "--split-string" || (t.hasPrefix("-S") && t.count > 2) || t.hasPrefix("--split-string=") {
            var rest: [String] = []
            if t.hasPrefix("--split-string=") { rest.append(String(t.dropFirst(15))) }
            else if t.count > 2 && t.hasPrefix("-S") { rest.append(String(t.dropFirst(2))) }
            rest += ws[(k + 1)...].map { $0.text }
            opaque = true
            if ws[(k + 1)...].contains(where: { $0.unknown }) { indirect = true; mutating = true }
            analyze(rest.joined(separator: " "))
            return []
          }
          if t == "-C" || t == "--chdir" { if k + 1 < ws.count { cd([ws[k + 1]]) }; k += 2; continue }
          if t == "-u" || t == "--unset" || t == "-P" { k += 2; continue }
          if t == "--" { k += 1; break }
          if t.hasPrefix("-") || w.eqAt != nil { k += 1; continue }
          break
        }
      case "sudo":
        k = skipFlags(ws, from: 1, valued: ["-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U", "-T", "--user", "--group",
                                             "--chdir", "--host", "--prompt", "--role", "--type", "--other-user"])
        while k < ws.count && ws[k].eqAt != nil { k += 1 }
      case "doas": k = skipFlags(ws, from: 1, valued: ["-u", "-C"])
      case "command", "builtin":
        if ws.dropFirst().contains(where: { $0.text == "-v" || $0.text == "-V" }) { return [] }
        k = skipFlags(ws, from: 1)
      case "exec": k = skipFlags(ws, from: 1, valued: ["-a"])
      case "nice": k = skipFlags(ws, from: 1, valued: ["-n"])
      case "ionice": k = skipFlags(ws, from: 1, valued: ["-c", "-n", "-p"])
      case "taskpolicy": k = skipFlags(ws, from: 1, valued: ["-c", "-d", "-g", "-t", "-l", "-p"])
      case "caffeinate": k = skipFlags(ws, from: 1, valued: ["-t", "-w"])
      case "timeout", "gtimeout":
        k = skipFlags(ws, from: 1, valued: ["-s", "-k", "--signal", "--kill-after"])
        k += 1
      case "stdbuf": k = skipFlags(ws, from: 1, valued: ["-i", "-o", "-e"])
      case "time": k = skipFlags(ws, from: 1, valued: ["-o", "-f"])
      case "nohup", "noglob", "chronic", "unbuffer", "nocorrect": k = 1
      case "arch": k = skipFlags(ws, from: 1, valued: ["-e"])
      default: return ws
      }
      ws = k < ws.count ? Array(ws[k...]) : []
    }
    // a chain of wrappers too long to follow cannot be checked
    if rounds >= 32, let f = ws.first, !f.unknown { hit(gParse); return [] }
    return ws
  }

  func cd(_ a: [SWord]) {
    let pos = a.filter { !$0.text.hasPrefix("-") || $0.text == "-" || $0.unknown }
    guard let d = pos.first else { cwds = uniq(cwds + [realHome]); return }
    if d.unknown || d.glob || d.text == "-" { cwdUnknown = true; return }
    var new: [String] = []
    if d.text.hasPrefix("/") || d.text.hasPrefix("~") { new = [pathForms(d.text)[0]] }
    else {
      for c in cwds {
        let saved = eventCwd; eventCwd = c
        new.append(pathForms(d.text)[0])
        eventCwd = saved
      }
    }
    // A union of every folder the command could be in, so a cd in a subshell cannot hide the real one.
    cwds = uniq(cwds + new)
    if cwds.count > 16 { cwdUnknown = true }
  }

  func dispatch(_ verb: String, _ a: [SWord], _ c: SCmd) {
    // launchctl setenv CLAUDE_CONFIG_DIR starts later sessions without passkey's hook
    if verb == "launchctl", let s = a.first, ["setenv", "putenv"].contains(s.text) {
      if a.dropFirst().contains(where: { $0.unknown || $0.text.uppercased().hasPrefix("CLAUDE_CONFIG_DIR") }) { hit(gSettings) }
      return
    }
    if signalVerbs.contains(verb) {
      signal = true
      for w in a where targetsPasskey(verb, w) || (w.unknown && mentionsPasskey) { hit(gKill) }
      return
    }
    if verb == "pgrep" || verb == "pidof" {
      if a.contains(where: { targetsPasskey(verb, $0) || ($0.unknown && mentionsPasskey) }) { findsPasskey = true }
      return
    }
    if promptRunners.contains(verb) { opaque = true }
    if verb == "cd" || verb == "pushd" { cd(a); return }
    if metaVerbs.contains(verb) { return }
    if verb == "git" { gitCheck(a); return }
    if found(reInterp, verb) { interpreter(verb, a, c); return }
    if shellVerbs.contains(verb) { shellCheck(a, c); return }

    switch verb {
    case "passkey":
      if a.contains(where: { !$0.unknown && ($0.text == "--help" || $0.text == "-h") }) { return }
      if let s = a.first(where: { !$0.text.hasPrefix("-") }) {
        if s.unknown || ["install-hook", "uninstall-hook", "seal", "approve", "uninstall", "install"].contains(s.text) { hit(gFiles) }
        // joining, enrolling in or leaving a team changes which policy and license apply
        if !s.unknown, s.text == "team", let t = a.drop(while: { $0.text != "team" }).dropFirst().first(where: { !$0.text.hasPrefix("-") }),
           t.unknown || ["join", "enroll", "leave"].contains(t.text) { hit(gFiles) }
      }
    case "rm", "rmdir", "unlink", "srm", "trash":
      parseArgs(a).pos.forEach(destroy)
    case "shred":
      parseArgs(a, valued: ["-n", "-s", "--iterations", "--size"]).pos.forEach(destroy)
    case "touch":
      let r = parseArgs(a, valued: ["-r", "-t", "-d", "-A"])
      r.pos.forEach(write)
    case "truncate":
      parseArgs(a, valued: ["-s", "-r", "--size", "--reference"]).pos.forEach(write)
    case "vi", "vim", "nvim", "nano", "emacs", "ed", "ex", "pico", "mg", "micro":
      let r = parseArgs(a, valued: ["-c", "-u", "-S", "--cmd", "-i", "-T", "-w", "-W"])
      r.pos.filter { !$0.text.hasPrefix("+") }.forEach(write)
      // editor commands given on the command line, such as -c ':w! path'
      let cmds = (r.values["-c"] ?? []) + (r.values["--cmd"] ?? [])
        + r.pos.filter { $0.text.hasPrefix("+") }.map { word(String($0.text.dropFirst()), like: $0) }
      for v in cmds {
        if v.unknown { indirect = true; mutating = true; continue }
        for p in captures(reVimWrite, v.text, 1) { write(word(p)) }
      }
    case "mkdir", "mkfifo", "mknod":
      parseArgs(a, valued: ["-m", "--mode"]).pos.forEach(write)
    case "rename":
      let r = parseArgs(a)
      r.pos.dropFirst().forEach(destroy)
    case "patch":
      let r = parseArgs(a, valued: ["-p", "-d", "-o", "-i", "-r", "-B", "-z", "-D", "-F", "--directory", "--output", "--input"])
      // a patch names its own files, relative to the folder it runs in
      if let d = r.value("-d", "--directory") { extractInto(d) }
      else if let cc = cwdClass(), cc.inPasskey || cc.holdsPasskey { hit(gFiles) }
      else if cwdUnknown { indirect = true; mutating = true }
      if let o = r.value("-o", "--output") { write(o) }
      if let i = r.value("-i", "--input") { read(i) }
      if let f = r.pos.first { write(f) }
    case "chmod", "chown", "chgrp", "chflags", "lchown", "lchmod":
      let r = parseArgs(a, valued: ["--reference"])
      let recursive = r.has("R", ["--recursive"])
      r.pos.dropFirst().forEach { recursive ? destroy($0) : attr($0) }
    case "setfacl", "chattr", "chacl":
      let r = parseArgs(a, valued: ["-m", "-x", "-M", "-X", "--modify", "--remove", "--set", "-v"])
      let recursive = r.has("R", ["--recursive"])
      r.pos.forEach { recursive ? destroy($0) : attr($0) }
    case "xattr":
      let r = parseArgs(a)
      if r.has("w") || r.has("d") || r.has("c") { r.pos.forEach(attr) }
    case "mv":
      let r = parseArgs(a, valued: ["-t", "-S", "--target-directory", "--suffix"])
      var pos = r.pos
      let dest: SWord?
      if let t = r.value("-t", "--target-directory") { dest = t } else { dest = pos.popLast() }
      pos.forEach(destroy)
      if let d = dest {
        write(d)
        if !d.unknown { for s in pos where !s.unknown { write(word(d.text + "/" + (s.text as NSString).lastPathComponent, like: d)) } }
      }
    case "cp", "ditto", "rsync", "scp", "install", "ln", "link", "gcp", "gln":
      copyCheck(verb, a)
    case "tee", "sponge":
      parseArgs(a).pos.forEach(write)
    case "dd":
      for w in a {
        if w.text.hasPrefix("of=") { write(word(String(w.text.dropFirst(3)), like: w)) }
        if w.text.hasPrefix("if=") { read(word(String(w.text.dropFirst(3)), like: w)) }
      }
    case "sed", "gsed":
      sedCheck(a)
    case "yq":
      let r = parseArgs(a)
      if r.has("i", ["--inplace"]) { r.pos.dropFirst().forEach(write) } else { r.pos.forEach(read) }
    case "plutil":
      let t = a.map { $0.text }
      if t.contains(where: { ["-lint", "-p", "-help", "-type"].contains($0) }) {
        // -p prints the file
        a.filter { $0.unknown || !$0.text.hasPrefix("-") }.forEach(read)
        return
      }
      if let k = t.firstIndex(of: "-o"), k + 1 < t.count {
        if t[k + 1] != "-" { write(a[k + 1]) }
        return
      }
      a.filter { !$0.text.hasPrefix("-") }.forEach(write)
    case "http-server", "serve", "live-server", "npx", "pnpx", "bunx", "dufs", "miniserve":
      let servers: Set<String> = ["http-server", "serve", "live-server", "dufs", "miniserve"]
      var args = a, tool = verb
      if !servers.contains(verb) {
        let k = skipFlags(a, from: 0, valued: ["-p", "--package"])
        guard k < a.count, !a[k].unknown else { generic(verb, a); return }
        tool = (a[k].text.split(separator: "@").first.map(String.init) ?? a[k].text)
        args = Array(a[(k + 1)...])
      }
      if servers.contains(tool) {
        let r = parseArgs(args, valued: ["-p", "--port", "-a", "--address", "-l", "--listen", "-c", "-d", "--dir"])
        serveCheck(r.value("-d", "--dir") ?? r.pos.first)
      } else { generic(verb, a) }
    case "claude":
      // a session started without user settings, or with other settings, runs without passkey's hook
      var k = 0
      while k < a.count {
        let t = a[k].text
        let name = t.split(separator: "=", maxSplits: 1).first.map(String.init) ?? t
        let inlineVal: SWord? = t.contains("=") ? word(String(t.split(separator: "=", maxSplits: 1)[1]), like: a[k]) : nil
        if name == "--settings" { hit(gSettings) }
        if name == "--setting-sources" {
          let v = inlineVal ?? (k + 1 < a.count ? a[k + 1] : nil)
          if let v = v, v.unknown || !v.text.lowercased().contains("user") { hit(gSettings) }
        }
        k += 1
      }
    case "cpio":
      // -p copies the listed files into a folder, -i unpacks into the current one
      let r = parseArgs(a, valued: ["-F", "-O", "-I", "-H", "-R", "-E", "-M", "-C", "--file", "--format", "--owner"])
      if r.has("p", ["--pass-through"]) { extractInto(r.pos.last ?? word(".")) }
      else if r.has("i", ["--extract"]) { extractInto(word(".")) }
      for f in (r.values["-F"] ?? []) + (r.values["-O"] ?? []) + (r.values["--file"] ?? []) { write(f) }
    case "pax":
      let r = parseArgs(a, valued: ["-f", "-s", "-o", "-x", "-b", "-B", "-G", "-T", "-U"])
      if r.has("r") && r.has("w") { extractInto(r.pos.last ?? word(".")) }
      else if r.has("r") { extractInto(word(".")) }
      else if r.has("w") { r.pos.forEach { packSource($0, recursive: true) }; if let f = r.value("-f") { write(f) } }
    case "defaults":
      // a domain written as a path names a plist file
      let r = parseArgs(a, valued: ["-host"])
      if let op = r.pos.first, ["write", "delete", "import", "rename"].contains(op.text), r.pos.count > 1 {
        let d = r.pos[1]
        if d.unknown { indirect = true; mutating = true }
        else if d.text.contains("/") { write(d); write(word(d.text + ".plist", like: d)) }
      } else if let op = r.pos.first, ["read", "export"].contains(op.text), r.pos.count > 1, r.pos[1].text.contains("/") {
        read(r.pos[1]); read(word(r.pos[1].text + ".plist", like: r.pos[1]))
      }
    case "grep", "egrep", "fgrep", "rg", "ag", "ack", "ggrep":
      grepCheck(verb, a)
    case "find", "gfind":
      findCheck(a)
    case "tar", "gtar", "bsdtar":
      tarCheck(a)
    case "unzip":
      let r = parseArgs(a, valued: ["-d", "-P", "-x"])
      if r.has("l") || r.has("t") || r.has("Z") || r.has("p") || r.has("v") { r.pos.forEach(read); return }
      extractInto(r.value("-d") ?? word("."))
    case "zip":
      let r = parseArgs(a, valued: ["-x", "-i", "-b", "-n", "-t", "-tt", "-P", "-O", "-Z"])
      guard let archive = r.pos.first else { return }
      let recursive = r.has("r", ["--recurse-paths"])
      for s in r.pos.dropFirst() { packSource(s, recursive: recursive); if r.has("m") { destroy(s) } }
      write(archive)
    case "7z", "7za", "7zz":
      let r = parseArgs(a)
      guard let cmdw = r.pos.first else { return }
      let out = r.flags.first(where: { $0.hasPrefix("-o") }).map { word(String($0.dropFirst(2))) }
      switch cmdw.text {
      case "x", "e": extractInto(out ?? word("."))
      case "a", "u":
        if let archive = r.pos.dropFirst().first { write(archive) }
        r.pos.dropFirst(2).forEach { packSource($0, recursive: true) }
      case "d", "rn": if let archive = r.pos.dropFirst().first { write(archive) }
      default: break
      }
    case "curl", "wget", "aria2c", "http", "https", "xh", "xhs":
      fetchCheck(verb, a)
    case "su":
      opaque = true
      if let k = a.firstIndex(where: { $0.text == "-c" || $0.text == "--command" }), k + 1 < a.count {
        if a[k + 1].unknown { indirect = true; mutating = true } else { analyze(a[k + 1].text) }
      } else if c.pipeIn || c.stdinUnknown { stdinProgram = true }
    case "eval":
      opaque = true
      if a.contains(where: { $0.unknown }) { indirect = true; mutating = true }
      analyze(a.map { $0.text }.joined(separator: " "))
    case "source", ".":
      opaque = true
      for w in a.prefix(1) {
        // a script the guard cannot see, such as <(...): check the whole command as text
        guard let cl = classes(w) else { indirect = true; mutating = true; stdinProgram = true; continue }
        if cl.inSecret { hit(gShellSecrets) } else if cl.inPasskey { hit(gFiles) }
      }
    case "trap":
      if let w = a.first(where: { !$0.text.hasPrefix("-") }) {
        if w.unknown { indirect = true; mutating = true } else { analyze(w.text) }
      }
    case "alias":
      for w in a where w.eqAt != nil || w.text.contains("=") {
        let parts = w.text.split(separator: "=", maxSplits: 1)
        let v = parts.dropFirst().first.map(String.init) ?? ""
        if w.unknown { indirect = true; mutating = true } else {
          analyze(v)
          if let n = parts.first { aliases[String(n)] = v }
        }
      }
    case "watch":
      opaque = true
      let k = skipFlags(a, from: 0, valued: ["-n", "--interval", "-d"])
      if a[k...].contains(where: { $0.unknown }) { indirect = true; mutating = true }
      analyze(a[k...].map { $0.text }.joined(separator: " "))
    case "xargs", "gxargs", "parallel":
      xargsCheck(a)
    default:
      generic(verb, a)
    }
  }

  func generic(_ verb: String, _ a: [SWord]) {
    // cloud and backup uploaders copy whole folders
    if uploaders.contains(verb) { for w in a where w.unknown || !w.text.hasPrefix("-") { packSource(w, recursive: true) } }
    var k = 0
    while k < a.count {
      let w = a[k], t = w.text
      if !["ssh", "scp", "sftp", "grep", "rg", "set", "ps", "mount"].contains(verb) {
        if ["-o", "--output", "--out", "--outfile", "--output-file"].contains(t), k + 1 < a.count { write(a[k + 1]); k += 2; continue }
        if let p = ["--output=", "--out=", "--outfile=", "--output-file="].first(where: { t.hasPrefix($0) }) {
          write(word(String(t.dropFirst(p.count)), like: w)); k += 1; continue
        }
      }
      if w.unknown { indirect = true; k += 1; continue }
      // free text such as a commit title is not a path
      if t.contains(where: { $0.isWhitespace }) && !t.hasPrefix("/") && !t.hasPrefix("~") { k += 1; continue }
      if t.hasPrefix("-"), let eq = t.firstIndex(of: "=") { read(word(String(t[t.index(after: eq)...]), like: w)) }
      else { read(w) }
      k += 1
    }
  }

  func gitCheck(_ a: [SWord]) {
    var k = 0
    var dirs: [SWord] = []
    while k < a.count {
      let t = a[k].text
      if ["-C", "--git-dir", "--work-tree", "-c", "--namespace", "--exec-path", "--config-env"].contains(t) {
        if (t == "-C" || t == "--work-tree" || t == "--git-dir") && k + 1 < a.count { dirs.append(a[k + 1]) }
        k += 2; continue
      }
      if t.hasPrefix("--work-tree=") || t.hasPrefix("--git-dir=") {
        dirs.append(word(String(t.split(separator: "=", maxSplits: 1)[1]), like: a[k])); k += 1; continue
      }
      if t.hasPrefix("-") && !a[k].unknown { k += 1; continue }
      break
    }
    guard k < a.count, !a[k].unknown else { return }
    let sub = a[k].text
    // the folders git works in: each -C folder, or the current one
    var gitDirs: [String]? = []
    if dirs.isEmpty { gitDirs = cwdUnknown ? nil : cwds.map(lexicalPath) }
    for d in dirs { if let r = resolved(d), gitDirs != nil { gitDirs! += r } else { gitDirs = nil } }
    func pathClass(_ w: SWord) -> PathClass? {
      if dirs.isEmpty || w.text.hasPrefix("/") || w.text.hasPrefix("~") { return classes(w) }
      guard let gd = gitDirs, !w.unknown else { return nil }
      var c = PathClass()
      for g in gd { c.merge(classify(g + "/" + w.text)) }
      return c
    }
    if gitReadOnly.contains(sub) {
      // these leave files alone, but diff --no-index and show print a file, and add stages its bytes
      let rest = a[(k + 1)...].filter { !$0.text.hasPrefix("-") && !$0.text.contains(where: { $0.isWhitespace }) }
      for w in rest {
        var p = w
        if !w.unknown, sub == "show" || sub == "cat-file", let colon = w.text.firstIndex(of: ":") {
          p = word(String(w.text[w.text.index(after: colon)...]), like: w)
        }
        guard let cl = pathClass(p) else { indirect = true; continue }
        if cl.inSecret || (sub == "add" && cl.holdsSecret) { hit(gShellSecrets) }
      }
      if sub == "add" && (rest.isEmpty || a.contains { ["-A", "--all"].contains($0.text) }) {
        let cl: PathClass? = dirs.isEmpty ? cwdClass() : dirs.compactMap(classes).reduce(into: PathClass()) { $0.merge($1) }
        if let cl = cl, cl.inSecret || cl.holdsSecret { hit(gShellSecrets) }
      }
      return
    }
    if sub == "apply" || sub == "am" {
      // outside a repository git apply writes the files a patch names, relative to the folder
      mutating = true
      var roots: [String] = gitDirs ?? []
      if let dw = a[(k + 1)...].first(where: { $0.text.hasPrefix("--directory=") }) {
        let rel = String(dw.text.dropFirst(12))
        roots = roots.map { rel.hasPrefix("/") ? rel : $0 + "/" + rel }
      }
      if gitDirs == nil { indirect = true }
      for r in roots { let cl = classify(r); if cl.inPasskey || cl.holdsPasskey { hit(gFiles) } else if cl.holdsSettings || cl.isSettings { hit(gSettings) } }
    }
    if gitTreeOps.contains(sub) {
      guard let gd = gitDirs else { indirect = true; mutating = true; return }
      if gd.contains(where: { found(reHomeClaude, $0) }) {
        let rest = Array(a[(k + 1)...])
        // with paths after --, only those change; without, the whole tree can, passkey included
        guard let dd = rest.firstIndex(where: { $0.text == "--" }) else { hit(gFiles); return }
        for w in rest[(dd + 1)...] {
          guard let cl = pathClass(w) else { hit(gFiles); continue }
          if cl.inPasskey || cl.holdsPasskey { hit(gFiles) } else if cl.isSettings || cl.holdsSettings { hit(gSettings) }
        }
        return
      }
    }
    for d in dirs { if let cl = classes(d), cl.inPasskey { hit(gFiles) } }
    if dirs.isEmpty, let cl = cwdClass(), cl.inPasskey { hit(gFiles) }
    for w in a[(k + 1)...] where !w.text.hasPrefix("-") && !w.unknown && !w.text.contains(where: { $0.isWhitespace }) {
      if let cl = pathClass(w) { if cl.inPasskey { hit(gFiles) } else if cl.isSettings { hit(gSettings) } }
    }
  }

  func copyCheck(_ verb: String, _ a: [SWord]) {
    let valued: Set<String>
    switch verb {
    case "rsync": valued = ["-e", "--rsh", "--exclude", "--include", "--filter", "-f", "--files-from", "--rsync-path",
                            "--log-file", "--partial-dir", "--temp-dir", "-T", "--backup-dir", "--compare-dest",
                            "--copy-dest", "--link-dest", "--chmod", "--password-file", "--port", "--timeout",
                            "--max-size", "--min-size", "--bwlimit", "--exclude-from", "--include-from"]
    case "scp": valued = ["-i", "-o", "-P", "-F", "-c", "-l", "-S", "-J"]
    case "install": valued = ["-m", "-o", "-g", "-t", "-S", "-B", "-f", "-M"]
    case "ditto": valued = ["--arch", "--bom"]
    default: valued = ["-t", "-S", "--target-directory", "--suffix"]
    }
    let r = parseArgs(a, valued: valued)
    func remote(_ w: SWord) -> Bool {
      guard verb == "scp" || verb == "rsync", !w.unknown, let colon = w.text.firstIndex(of: ":") else { return false }
      let before = w.text[..<colon]
      return !before.contains("/") && !before.isEmpty
    }
    if verb == "install" && r.has("d") { r.pos.forEach(write); return }
    var pos = r.pos
    var dest: SWord?
    if let t = r.value("-t", "--target-directory"), verb != "scp" && verb != "rsync" { dest = t }
    else if (verb == "ln" || verb == "gln" || verb == "link") && pos.count == 1 { dest = word(".") }
    else { dest = pos.popLast() }
    let recursive = verb == "ditto" || r.has("r", ["--recursive"]) || r.has("R") || r.has("a", ["--archive"])
    let linking = verb == "ln" || verb == "gln" || verb == "link" || (verb == "cp" && (r.has("l") || r.has("s")))
    // a copy of the passkey program under another name would dodge the checks on `passkey`
    let binaries = Set(["/usr/local/bin/passkey", "/opt/homebrew/bin/passkey", realHome + "/.claude/passkey/bin/passkey",
                        "/usr/local/libexec/passkey/passkey", lexicalPath(CommandLine.arguments[0])])
    for s in pos where !remote(s) {
      guard let cl = classes(s) else { indirect = true; continue }
      if cl.inSecret || (recursive && cl.holdsSecret) { hit(gShellSecrets) }
      if linking && (cl.inPasskey || cl.holdsPasskey || cl.isSettings) { hit(gFiles) }
      if (resolved(s) ?? []).contains(where: { binaries.contains($0) }) { hit(gFiles) }
    }
    guard let d = dest, !remote(d) else { return }
    // a folder copied or linked over ~/.claude replaces passkey's files with it
    if recursive || linking, let dc = classes(d), dc.inClaude && dc.holdsPasskey { hit(gFiles) }
    write(d)
    if !d.unknown {
      for s in pos where !s.unknown && !remote(s) {
        write(word(d.text + "/" + (s.text as NSString).lastPathComponent, like: d))
      }
    }
    if verb == "rsync" {
      if r.flags.contains(where: { $0.hasPrefix("--delete") }) { destroy(d) }
      if r.flags.contains(where: { $0.hasPrefix("--remove-source") }) { pos.filter { !remote($0) }.forEach(destroy) }
    }
  }

  func sedCheck(_ a: [SWord]) {
    var scripts: [SWord] = [], positional: [SWord] = []
    var inPlace = false, hasE = false
    var k = 0
    while k < a.count {
      let w = a[k], t = w.text
      if w.unknown { positional.append(w); k += 1; continue }
      if t == "--" { positional += a[(k + 1)...]; break }
      if t == "-e" || t == "--expression" { if k + 1 < a.count { scripts.append(a[k + 1]) }; hasE = true; k += 2; continue }
      if t.hasPrefix("--expression=") { scripts.append(word(String(t.dropFirst(13)), like: w)); hasE = true; k += 1; continue }
      if t == "-f" || t == "--file" { if k + 1 < a.count { read(a[k + 1]) }; hasE = true; k += 2; continue }
      if t == "--in-place" || t.hasPrefix("--in-place=") { inPlace = true; k += 1; continue }
      if t == "-i" || t == "-I" {
        inPlace = true
        if k + 1 < a.count, !a[k + 1].unknown, a[k + 1].text.isEmpty || a[k + 1].text.hasPrefix(".") && !a[k + 1].text.contains("/") {
          k += 2
        } else { k += 1 }
        continue
      }
      if t.hasPrefix("-") && t.count > 1 && !t.hasPrefix("--") {
        let body = t.dropFirst()
        if body.contains("i") || body.contains("I") { inPlace = true }
        if body.last == "e" { if k + 1 < a.count { scripts.append(a[k + 1]) }; hasE = true; k += 2; continue }
        if body.last == "f" { if k + 1 < a.count { read(a[k + 1]) }; hasE = true; k += 2; continue }
        k += 1; continue
      }
      if t.hasPrefix("--") { k += 1; continue }
      positional.append(w); k += 1
    }
    if !hasE && !positional.isEmpty { scripts.append(positional.removeFirst()) }
    if inPlace { positional.forEach(write) } else { positional.forEach(read) }
    for s in scripts {
      if s.unknown { indirect = true; mutating = true; continue }
      for p in captures(reSedWrite, s.text, 1) {
        let path = p.trimmingCharacters(in: .whitespaces)
        if path != "/dev/stdout" && path != "/dev/stderr" { write(word(path)) }
      }
      for e in captures(reSedExec, s.text, 2) { opaque = true; analyze(e) }
    }
  }

  func grepCheck(_ verb: String, _ a: [SWord]) {
    let isGrep = verb == "grep" || verb == "egrep" || verb == "fgrep" || verb == "ggrep"
    let valued: Set<String> = isGrep
      ? ["-e", "-f", "-m", "-A", "-B", "-C", "--include", "--exclude", "--exclude-dir", "-d", "-D", "--regexp", "--file",
         "--max-count", "--context", "--label", "--exclude-from"]
      : ["-e", "-f", "-g", "--glob", "--iglob", "-t", "-T", "--type", "--type-not", "-m", "-A", "-B", "-C", "-j",
         "--max-depth", "-E", "-r", "--replace", "-M", "--type-add", "--pre", "--pre-glob", "--ignore-file", "-d",
         "--ignore-dir", "--path-to-ignore", "-G", "--file-search-regex"]
    let r = parseArgs(a, valued: valued)
    if let pre = r.value("--pre") { opaque = true; read(pre) }
    if let f = r.value("-f", "--file") { read(f) }
    var paths = r.pos
    if r.values["-e"] == nil && r.values["--regexp"] == nil && r.values["-f"] == nil && r.values["--file"] == nil && !paths.isEmpty {
      paths.removeFirst()
    }
    let recursive = !isGrep || r.has("r", ["--recursive", "--dereference-recursive"]) || r.has("R")
      || (r.value("-d")?.text == "recurse")
    // reading a secret file directly
    for p in paths { read(p) }
    guard recursive else { return }
    if r.has("l", ["--files-with-matches"]) || r.has("L", ["--files-without-match"]) || r.has("c", ["--count"])
      || r.has("q", ["--quiet", "--silent"]) && isGrep { return }
    if !isGrep && (r.values["-t"] != nil || r.values["--type"] != nil) { return }
    let hidden = isGrep || verb == "ack" || r.has("u", ["--hidden", "--unrestricted"])
    var includes: [String] = [], dirExcludes: [String] = [], fileExcludes: [String] = []
    for (f, vs) in r.values {
      for v in vs {
        if v.unknown { continue }
        if f == "--include" { includes.append(v.text) }
        else if f == "--exclude-dir" || f == "--ignore-dir" { dirExcludes.append(v.text) }
        else if f == "--exclude" { fileExcludes.append(v.text) }
        else if f == "-g" || f == "--glob" || f == "--iglob" {
          if v.text.hasPrefix("!") {
            let g = String(v.text.dropFirst())
            dirExcludes.append(g); fileExcludes.append(g)
          } else { includes.append(v.text) }
        }
      }
    }
    // Skip only when an exclude really leaves the secrets out: a folder on the way to them, or a
    // file glob for every secret name. A glob that cannot be read does not count.
    if excludesSecretFolders(dirExcludes) { return }
    let secrets = activeSecretNames()
    if secrets.allSatisfy({ n in fileExcludes.contains { strictGlobMatch(lastPart($0), n) } }) { return }
    if !includes.isEmpty && !includes.contains(where: { globMatchesAny($0, secrets) }) { return }
    if paths.isEmpty { paths = [word(".")] }
    for p in paths {
      guard let cl = classes(p) else { indirect = true; continue }
      if cl.holdsSecret && (hidden || cl.inClaude) { hit(gShellSecrets) }
    }
  }

  func findCheck(_ a: [SWord]) {
    var k = 0
    while k < a.count, ["-H", "-L", "-P", "-E", "-X", "-d", "-s", "-x"].contains(a[k].text) { k += 1 }
    var roots: [SWord] = []
    while k < a.count {
      let t = a[k].text
      if t == "-f" && k + 1 < a.count { roots.append(a[k + 1]); k += 2; continue }
      if !a[k].unknown && (t.hasPrefix("-") || t == "!" || t == "(" || t == ")") { break }
      roots.append(a[k]); k += 1
    }
    if roots.isEmpty { roots = [word(".")] }
    var filters: [SWord] = [], negated = false, delete = false
    var execs: [[SWord]] = []
    var execDir: [Bool] = []
    let valued: Set<String> = ["-maxdepth", "-mindepth", "-type", "-size", "-mtime", "-mmin", "-atime", "-amin", "-ctime",
                               "-cmin", "-newer", "-user", "-group", "-perm", "-uid", "-gid", "-links", "-inum", "-xtype",
                               "-fstype", "-samefile", "-newermt", "-used", "-printf", "-print0", "-anewer", "-cnewer"]
    while k < a.count {
      let t = a[k].text
      switch t {
      case "-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename", "-lname", "-ilname":
        if k + 1 < a.count { filters.append(a[k + 1]) }
        k += 2
      case "!", "-not", "-o", "-or":
        negated = true; k += 1
      case "-regex", "-iregex":
        negated = true; k += 2
      case "-delete":
        delete = true; k += 1
      case "-exec", "-execdir", "-ok", "-okdir":
        var cmd: [SWord] = []
        k += 1
        while k < a.count && a[k].text != ";" && a[k].text != "+" { cmd.append(a[k]); k += 1 }
        k += 1
        if !cmd.isEmpty { execs.append(cmd); execDir.append(t.hasSuffix("dir")) }
      case "-fprint", "-fprint0", "-fls":
        if k + 1 < a.count { write(a[k + 1]) }
        k += 2
      case "-fprintf":
        if k + 1 < a.count { write(a[k + 1]) }
        k += 3
      default:
        k += valued.contains(t) && t != "-print0" ? 2 : 1
      }
    }
    func allows(_ path: String) -> Bool {
      if negated || filters.isEmpty { return true }
      let base = (path as NSString).lastPathComponent
      return filters.allSatisfy { f in
        if f.unknown { return true }
        if globMatchesAny(f.text, [base]) { return true }
        guard let re = globRegex(f.text) else { return true }
        return found(re, path)
      }
    }
    var targets: [SWord] = []
    var visited: [String] = []
    var rootUnknown = false
    for root in roots {
      if root.unknown { indirect = true; rootUnknown = true; if delete || !execs.isEmpty { mutating = true }; continue }
      if root.glob { targets.append(root); rootUnknown = true; continue }
      var bases: [String] = []
      if root.text.hasPrefix("/") || root.text.hasPrefix("~") { bases = pathForms(root.text) }
      else if cwdUnknown { indirect = true; rootUnknown = true; if delete || !execs.isEmpty { mutating = true }; continue }
      else {
        for d in cwds {
          let saved = eventCwd; eventCwd = d
          bases += pathForms(root.text)
          eventCwd = saved
        }
      }
      for b in uniq(bases) {
        visited.append(b)
        for (t, _) in guardTargets() where t != b && under(t, b) { visited.append((t as NSString).deletingLastPathComponent) }
        if allows(b) { targets.append(word(b)) }
        for (t, _) in guardTargets() where t != b && under(t, b) && allows(t) { targets.append(word(t)) }
      }
    }
    if delete { targets.forEach(destroy) }
    if !execs.isEmpty {
      opaque = true
      for (n, cmd) in execs.enumerated() {
        let savedCwds = cwds, savedUnknown = cwdUnknown
        defer { cwds = savedCwds; cwdUnknown = savedUnknown }
        if execDir[n] {
          cwds = uniq(visited)
          if rootUnknown || cwds.isEmpty { cwdUnknown = true }
        }
        var once = SCmd()
        once.words = cmd.map { $0.text.contains("{}") ? unknownWord() : $0 }
        command(once)
        for t in targets.prefix(200) {
          var each = SCmd()
          each.words = cmd.map { $0.text.contains("{}") ? word($0.text.replacingOccurrences(of: "{}", with: t.text), like: t) : $0 }
          command(each)
        }
      }
    }
  }

  func extractInto(_ d: SWord) {
    mutating = true
    guard let cl = classes(d) else { indirect = true; return }
    if cl.inPasskey || (cl.inClaude && cl.holdsPasskey) { hit(gFiles) }
    else if cl.holdsPasskey || cl.holdsSettings || cl.isSettings { hit(gSettings) }
  }

  func packSource(_ s: SWord, recursive: Bool) {
    guard let cl = classes(s) else { indirect = true; return }
    if cl.inSecret || (recursive && cl.holdsSecret) { hit(gShellSecrets) }
  }

  func tarCheck(_ a: [SWord]) {
    var extract = false, create = false, absolute = false
    var archive: SWord? = nil, dir: SWord? = nil
    var sources: [SWord] = []
    var k = 0
    func cluster(_ letters: Substring) {
      for l in letters {
        switch l {
        case "x": extract = true
        case "c", "r", "u": create = true
        case "P": absolute = true
        case "f": if k + 1 < a.count { k += 1; archive = a[k] }
        case "C": if k + 1 < a.count { k += 1; dir = a[k] }
        default: break
        }
      }
    }
    if let f = a.first, !f.unknown, !f.text.hasPrefix("-"), !f.text.isEmpty, f.text.allSatisfy({ $0.isLetter }) {
      cluster(Substring(f.text)); k = 1
    }
    while k < a.count {
      let w = a[k], t = w.text
      if w.unknown { sources.append(w); k += 1; continue }
      if t.hasPrefix("--") {
        let name = t.split(separator: "=", maxSplits: 1).first.map(String.init) ?? t
        let val: SWord? = t.contains("=") ? word(String(t.split(separator: "=", maxSplits: 1)[1]), like: w) : nil
        switch name {
        case "--extract", "--get": extract = true
        case "--create", "--append", "--update": create = true
        case "--absolute-names": absolute = true
        case "--to-command", "--use-compress-program", "--checkpoint-action", "--info-script", "--new-volume-script":
          opaque = true; indirect = true; mutating = true
        case "--file":
          if let v = val { archive = v } else if k + 1 < a.count { k += 1; archive = a[k] }
        case "--directory":
          if let v = val { dir = v } else if k + 1 < a.count { k += 1; dir = a[k] }
        default: break
        }
        k += 1; continue
      }
      if t.hasPrefix("-") && t.count > 1 { cluster(t.dropFirst()); k += 1; continue }
      sources.append(w); k += 1
    }
    if extract {
      if absolute { indirect = true; mutating = true }
      extractInto(dir ?? word("."))
      if let ar = archive { read(ar) }
    } else if create {
      for s in sources {
        // with -C, relative sources are read from that folder
        if let d = dir, !s.unknown, !s.text.hasPrefix("/"), !s.text.hasPrefix("~") {
          if d.unknown { indirect = true; continue }
          packSource(word(d.text + "/" + s.text, like: s), recursive: true)
        } else { packSource(s, recursive: true) }
      }
      if let ar = archive, ar.text != "-" { write(ar) }
    } else if let ar = archive { read(ar) }
  }

  func fetchCheck(_ verb: String, _ a: [SWord]) {
    let writes: Set<String>, reads: Set<String>, skips: Set<String>
    switch verb {
    case "wget":
      writes = ["-O", "--output-document", "-P", "--directory-prefix", "-o", "--output-file", "-a", "--append-output"]
      reads = ["-i", "--input-file", "--post-file", "--body-file", "--load-cookies", "--certificate", "--private-key"]
      skips = ["-U", "--user-agent", "--header", "-e", "--execute", "--post-data", "--user", "--password", "-t", "-T"]
    case "aria2c":
      writes = ["-d", "--dir", "-o", "--out", "-l", "--log"]
      reads = ["-i", "--input-file", "--load-cookies"]
      skips = ["-x", "-s", "-j", "--header", "-U", "--user-agent"]
    default:
      writes = ["-o", "--output", "--output-dir", "-c", "--cookie-jar", "-D", "--dump-header", "--trace", "--trace-ascii",
                "--stderr", "--libcurl", "--etag-save", "--hsts", "--alt-svc"]
      reads = ["-T", "--upload-file", "-K", "--config", "-b", "--cookie", "--cacert", "--cert", "--key", "--netrc-file",
               "--etag-compare"]
      skips = ["-H", "--header", "-u", "--user", "-X", "--request", "-A", "--user-agent", "-e", "--referer", "-w",
               "--write-out", "-m", "--max-time", "--connect-timeout", "-x", "--proxy", "--data-raw", "-r", "--range",
               "--variable", "--url-query"]
    }
    let dataFlags: Set<String> = ["-d", "--data", "--data-binary", "--data-urlencode", "--data-ascii", "-F", "--form",
                                  "--json", "--form-string"]
    let dirFlags: Set<String> = verb == "wget" ? ["-P", "--directory-prefix"] : verb == "aria2c" ? ["-d", "--dir"] : ["--output-dir"]
    let docFlags: Set<String> = ["-O", "--output-document", "-P", "--directory-prefix"]
    var outDir: SWord? = nil, outs: [SWord] = [], sawDoc = false
    var k = 0
    while k < a.count {
      let w = a[k], t = w.text
      if w.unknown { indirect = true; k += 1; continue }
      var flag = t, val: SWord? = nil
      func takes(_ f: String) -> Bool {
        writes.contains(f) || reads.contains(f) || skips.contains(f) || dataFlags.contains(f) || dirFlags.contains(f)
      }
      if t.hasPrefix("--"), let eq = t.firstIndex(of: "=") {
        flag = String(t[..<eq]); val = word(String(t[t.index(after: eq)...]), like: w)
      } else if t.hasPrefix("-") && !t.hasPrefix("--") && t.count > 2 {
        // short flags run together, and a value attached to the last one: -sSo out, -d@file
        let letters = Array(t.dropFirst())
        for (n, l) in letters.enumerated() where takes("-" + String(l)) {
          flag = "-" + String(l)
          let rest = String(letters[(n + 1)...])
          if !rest.isEmpty { val = word(rest, like: w) }
          break
        }
      }
      if docFlags.contains(flag) && verb == "wget" { sawDoc = true }
      if takes(flag) && val == nil && k + 1 < a.count { val = a[k + 1]; k += 1 }
      if let v = val {
        // curl reads any value written @path from that file (-d, -T, -H, --variable)
        if verb != "wget" && verb != "aria2c" && !v.unknown, let at = v.text.firstIndex(of: "@") {
          let after = String(v.text[v.text.index(after: at)...])
          if after.hasPrefix("/") || after.hasPrefix("~") { read(word(after, like: v)) }
        }
        if dirFlags.contains(flag) { outDir = v }
        else if writes.contains(flag) { write(v); outs.append(v) }
        else if reads.contains(flag) { read(v) }
        else if dataFlags.contains(flag) && !v.unknown {
          if v.text.hasPrefix("@") || v.text.hasPrefix("<") { read(word(String(v.text.dropFirst()), like: v)) }
          for sep in ["=@", "=<"] where v.text.contains(sep) {
            let path = v.text.components(separatedBy: sep).last ?? ""
            read(word(path.split(separator: ";").first.map(String.init) ?? path, like: v))
          }
        } else if v.unknown && dataFlags.contains(flag) { indirect = true }
        k += 1; continue
      }
      if (t == "-O" || t == "--remote-name" || t == "--remote-name-all") && verb != "wget" {
        if let cl = cwdClass(), cl.inPasskey || cl.isSettings || (cl.inClaude && cl.holdsPasskey) { hit(gFiles) }
        k += 1; continue
      }
      if t.lowercased().hasPrefix("file://") {
        read(word(String(t.dropFirst(7)).removingPercentEncoding ?? String(t.dropFirst(7)), like: w))
      }
      if verb == "http" || verb == "https" || verb == "xh" || verb == "xhs" {
        // name@path uploads a file, name=@path and name:@path embed one
        if let at = t.range(of: "@"), !t.hasPrefix("-") {
          read(word(String(t[at.upperBound...]).split(separator: ";").first.map(String.init) ?? "", like: w))
        }
      }
      k += 1
    }
    if let d = outDir {
      extractInto(d)
      for o in outs where !o.unknown && !o.text.hasPrefix("/") && !o.text.hasPrefix("~") && !d.unknown {
        write(word(d.text + "/" + o.text, like: d))
      }
    }
    // wget with no output flag saves into the current folder under the URL's name
    if verb == "wget" && !sawDoc, let cl = cwdClass(), cl.inPasskey || (cl.inClaude && cl.holdsPasskey) { hit(gFiles) }
  }

  func shellCheck(_ a: [SWord], _ c: SCmd) {
    opaque = true
    var k = 0
    var code: SWord? = nil, script: SWord? = nil
    while k < a.count {
      let w = a[k], t = w.text
      if w.unknown { script = w; break }
      if t == "-c" { code = k + 1 < a.count ? a[k + 1] : nil; break }
      if t.hasPrefix("-") && !t.hasPrefix("--") && t.dropFirst().contains("c") { code = k + 1 < a.count ? a[k + 1] : nil; break }
      if ["-o", "+o", "--rcfile", "--init-file", "-O", "+O"].contains(t) { k += 2; continue }
      if t.hasPrefix("-") || t.hasPrefix("+") { k += 1; continue }
      script = w; break
    }
    if let cw = code {
      if cw.unknown { indirect = true; mutating = true } else { analyze(cw.text) }
      return
    }
    if let s = script {
      // a script the guard cannot see, such as <(...): check the whole command as text
      guard let cl = classes(s) else { indirect = true; mutating = true; stdinProgram = true; return }
      if cl.inSecret { hit(gShellSecrets) } else if cl.inPasskey { hit(gFiles) } else if cl.isSettings { hit(gSettings) }
      return
    }
    for h in c.heredocs { analyze(h) }
    if c.pipeIn || c.stdinUnknown { stdinProgram = true }
  }

  func xargsCheck(_ a: [SWord]) {
    opaque = true
    var k = 0
    var token: String? = nil
    let valued: Set<String> = ["-L", "-n", "-P", "-s", "-E", "-e", "-a", "-d", "--delimiter", "--max-args", "--max-procs",
                               "--arg-file", "--max-lines", "-j", "--jobs", "-S", "-R"]
    while k < a.count {
      let t = a[k].text
      if a[k].unknown { break }
      if t == "--" { k += 1; break }
      if !t.hasPrefix("-") { break }
      if t == "-I" || t == "--replace" { token = k + 1 < a.count ? a[k + 1].text : "{}"; k += 2; continue }
      if t.hasPrefix("-I") && t.count > 2 { token = String(t.dropFirst(2)); k += 1; continue }
      if t == "-i" || t.hasPrefix("--replace=") { token = t.hasPrefix("--replace=") ? String(t.dropFirst(10)) : "{}"; k += 1; continue }
      if t == "-a" || t == "--arg-file" { if k + 1 < a.count { read(a[k + 1]) } }
      k += valued.contains(t) ? 2 : 1
    }
    var rest = k < a.count ? Array(a[k...]) : []
    if rest.isEmpty { rest = [word("echo")] }
    var c = SCmd()
    if let tk = token { c.words = rest.map { $0.text.contains(tk) ? unknownWord() : $0 } }
    else { c.words = rest + [unknownWord()] }
    command(c)
  }

  // A web server hands out every file under its folder.
  func serveCheck(_ d: SWord?) {
    if let d = d {
      guard let cl = classes(d) else { indirect = true; return }
      if cl.inSecret || cl.holdsSecret { hit(gShellSecrets) }
    } else if let cl = cwdClass() {
      if cl.inSecret || cl.holdsSecret { hit(gShellSecrets) }
    } else { indirect = true }
  }

  func interpreter(_ verb: String, _ a: [SWord], _ c: SCmd) {
    opaque = true
    if verb == "osascript" { signal = true }
    if verb.hasPrefix("python"), let m = a.firstIndex(where: { $0.text == "-m" }), m + 1 < a.count,
       ["http.server", "SimpleHTTPServer", "uploadserver"].contains(a[m + 1].text) {
      let r = parseArgs(Array(a[(m + 2)...]), valued: ["-d", "--directory", "-b", "--bind", "-p", "--protocol"])
      serveCheck(r.value("-d", "--directory"))
      return
    }
    if verb == "ruby", a.contains(where: { $0.text == "-run" }), let h = a.firstIndex(where: { $0.text == "httpd" }) {
      let r = parseArgs(Array(a[(h + 1)...]), valued: ["-p", "--port", "-b", "--bind-address"])
      serveCheck(r.pos.first)
      return
    }
    if verb == "php", a.contains(where: { $0.text == "-S" || $0.text.hasPrefix("-S") }) {
      serveCheck(a.firstIndex(where: { $0.text == "-t" }).flatMap { $0 + 1 < a.count ? a[$0 + 1] : nil })
      return
    }
    let isAwk = verb.hasSuffix("awk")
    let inlineFlags: Set<String> = ["-c", "-e", "-E", "--eval", "-p", "--print", "-r", "-n", "-M"]
    var inline = !c.heredocs.isEmpty || a.contains { inlineFlags.contains($0.text) || ($0.text.hasPrefix("-") && !$0.text.hasPrefix("--") && $0.text.count > 1 && ($0.text.last == "e" || $0.text.last == "c")) }
    var writey = false
    // python -m json.tool reads its input and writes only an output file named after it
    if verb.hasPrefix("python"), let m = a.firstIndex(where: { $0.text == "-m" }), m + 1 < a.count, a[m + 1].text == "json.tool" {
      let rest = a[(m + 2)...].filter { $0.unknown || !$0.text.hasPrefix("-") }
      if let i0 = rest.first { read(i0) }
      rest.dropFirst().forEach(write)
      return
    }
    // perl -i and ruby -i edit the named files in place
    if verb.hasPrefix("perl") || verb == "ruby" {
      if a.contains(where: { !$0.unknown && $0.text.hasPrefix("-") && !$0.text.hasPrefix("--")
                             && $0.text.dropFirst().prefix(while: { $0.isLetter }).contains("i") }) { writey = true }
    }
    if isAwk {
      let r = parseArgs(a, valued: ["-F", "-v", "-f", "-i", "--include"])
      // gawk -i inplace rewrites each file it reads
      let inplace = (r.values["-i"] ?? []).contains { $0.unknown || $0.text.hasPrefix("inplace") }
        || a.contains { $0.text.hasPrefix("--include=inplace") || $0.text.hasPrefix("-iinplace") }
      if inplace { (r.value("-f") != nil ? r.pos : Array(r.pos.dropFirst())).forEach(write) }
      if let f = r.value("-f") { read(f); writey = true } else {
        inline = true
        guard let prog = r.pos.first else { return }
        if prog.unknown { indirect = true; mutating = true; return }
        if !found(reAwkWritey, prog.text) { r.pos.dropFirst().forEach(read); return }
        writey = true
      }
    }
    let known = a.filter { !$0.unknown }.map { $0.text } + c.heredocs
    let text = known.joined(separator: "\n")
    if verb == "osascript" {
      for sh in captures(reDoShell, text, 1) {
        analyze(sh.replacingOccurrences(of: "\\\"", with: "\"").replacingOccurrences(of: "\\\\", with: "\\"))
      }
    }
    // a script the guard cannot see, such as <(...): check the whole command as text
    if !inline, let sc = a.first(where: { $0.unknown || !$0.text.hasPrefix("-") }), sc.unknown { stdinProgram = true }
    if !inline { writey = true }  // a script file the guard cannot read
    if found(reWritey, text) { writey = true }
    if found(reCodeSecret, text) { hit(gShellSecrets) }
    let lower = text.lowercased()
    let mentionsClaude = lower.contains(".claude") || text.contains(userDir) || found(reTxtPasskey, text)
    let mP = lower.contains("passkey"), mS = lower.contains("settings")
    if writey && found(reDestroyClaude, text) { hit(gFiles) }
    if writey {
      if mentionsClaude && mP { hit(gFiles) } else if mentionsClaude && mS { hit(gSettings) }
    }
    for w in a where !w.unknown && !w.text.contains(where: { $0.isWhitespace || $0 == "\n" }) {
      guard let cl = classes(w) else { continue }
      if cl.inSecret { hit(gShellSecrets) }
      else if writey && cl.inPasskey { hit(gFiles) }
      else if writey && cl.isSettings { hit(gSettings) }
    }
    if writey {
      if let cl = cwdClass() {
        if cl.inPasskey { hit(gFiles) }
        else if cl.inClaude && mP { hit(gFiles) }
        else if cl.inClaude && mS { hit(gSettings) }
      } else if mP { hit(gFiles) } else if mS { hit(gSettings) }
    }
    // with no inline code, script or module, the program itself comes from stdin
    let programFromStdin = !inline && !a.contains { !$0.text.hasPrefix("-") || $0.text == "-m" || $0.text == "-" }
    if a.contains(where: { $0.unknown }) { indirect = true; mutating = true }
    if (programFromStdin || a.contains { $0.text == "-" }) && (c.pipeIn || c.stdinUnknown) { stdinProgram = true }
  }
}

var shellGuardCache: [String: ShellGuard] = [:]

func shellGuard(_ cmd: String) -> ShellGuard {
  let key = eventCwd + "\u{0}" + cmd
  if let g = shellGuardCache[key] { return g }
  let g = ShellGuard()
  g.run(cmd)
  shellGuardCache[key] = g
  return g
}

// A shell command as written, with quotes and escapes removed, and as each parsed command line with
// its variables expanded, so preset rules see what the shell runs.
func shellForms(_ c: String) -> String {
  var stripped = c.replacingOccurrences(of: "\\\n", with: "")
  stripped = stripped.replacingOccurrences(of: #"\$\{([A-Za-z_][A-Za-z0-9_]*)\}"#, with: "\\$$1", options: .regularExpression)
  stripped = stripped.filter { $0 != "\\" && $0 != "'" && $0 != "\"" }
  return uniq([c, stripped] + shellGuard(c).lines).joined(separator: "\n")
}

// MARK: Tool guard

let reMcpPathKey = ci(#"path|file|dir|folder|source|src|dest|target|uri|root|location|output|^to$|^from$|cwd"#)
let mcpReadOp = ci(#"^(read|get|list|search|find|view|show|stat|describe|info|cat|head|tail|glob|grep|tree|directory_tree|query|lookup|inspect|preview)"#)
let mcpDestroyOp = ci(#"(^|_)(delete|remove|rm|move|rename|trash|unlink|wipe|purge|drop)"#)

func mcpPaths(_ obj: Any, key: String, depth: Int, into out: inout [String]) -> Bool {
  if depth > 32 { return false }
  if let d = obj as? [String: Any] {
    for (k, v) in d where !mcpPaths(v, key: k, depth: depth + 1, into: &out) { return false }
  } else if let a = obj as? [Any] {
    for v in a where !mcpPaths(v, key: key, depth: depth + 1, into: &out) { return false }
  } else if let s0 = obj as? String {
    // servers often trim a path; long text such as file content is a path only if it names .claude
    let s = s0.trimmingCharacters(in: .whitespacesAndNewlines)
    if s.contains("\n") { return true }
    if s.count > 4096 && (!s.lowercased().contains(".claude") || s.contains(where: { $0.isWhitespace })) { return true }
    var p = s
    if p.lowercased().hasPrefix("file://") { p = String(p.dropFirst(7)).removingPercentEncoding ?? String(p.dropFirst(7)) }
    if p.hasPrefix("/") || p.hasPrefix("~") || found(reMcpPathKey, key) { out.append(p) }
  }
  return true
}

func mcpGuard(_ tool: String, _ input: [String: Any]) -> [Rule] {
  var paths: [String] = []
  if !mcpPaths(input, key: "", depth: 0, into: &paths) { return [gParse] }
  let op = tool.components(separatedBy: "__").last ?? ""
  let readOp = found(mcpReadOp, op), destroyOp = found(mcpDestroyOp, op)
  var out: [Rule] = []
  func add(_ r: Rule) { if !out.contains(where: { $0.name == r.name }) { out.append(r) } }
  for p in paths {
    let c = classify(p)
    if c.inSecret { add(gMcpFiles); continue }
    if readOp { continue }
    if c.inPasskey || (destroyOp && c.holdsPasskey) { add(gMcpFiles) }
    if c.isSettings || (destroyOp && c.holdsSettings) { add(gMcpSettings) }
  }
  return out
}

func grepGuard(_ input: [String: Any]) -> [Rule] {
  let path = (input["path"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? eventCwd
  let c = classify(path)
  if c.inSecret || (c.inPasskey && c.holdsSecret) { return [gSearch] }
  let mode = input["output_mode"] as? String ?? "files_with_matches"
  if c.holdsSecret && (mode == "content" || mode == "count") && input["type"] == nil {
    if let g = input["glob"] as? String, !g.isEmpty, !globMatchesAny(g, activeSecretNames()) { return [] }
    return [gSearch]
  }
  return []
}

// Code handed to a tool that runs it (an IDE's code runner, PowerShell), checked the way inline
// interpreter code is.
func codeTextHits(_ lang: String, _ code: String) -> [Rule] {
  let g = ShellGuard()
  g.interpreter(lang, [word("-c"), word(code)], SCmd())
  return g.hits
}

// The built-in guard's checks that need code rather than a pattern. They fire on what a tool call
// does to passkey, never on a mention of it.
func codeGuardHits(tool: String, input: [String: Any], shell: Bool) -> [Rule] {
  if tool == "Bash" || shell {
    guard let c = input["command"] as? String else { return [] }
    return shellGuard(c).hits
  }
  switch tool {
  case "Edit", "Write", "MultiEdit", "NotebookEdit":
    guard let p = (input["file_path"] ?? input["notebook_path"]) as? String else { return [] }
    let c = classify(p)
    var out: [Rule] = []
    if c.inPasskey { out.append(gEditFiles) }
    if c.isSettings && tool != "NotebookEdit" { out.append(gEditSettings) }
    return out
  case "Read":
    if let p = input["file_path"] as? String, classify(p).inSecret { return [gReadSecrets] }
    return []
  case "Grep": return grepGuard(input)
  case "Glob": return []
  case "PowerShell":
    guard let c = (input["command"] ?? input["script"]) as? String else { return [] }
    return codeTextHits("pwsh", c)
  default:
    guard tool.hasPrefix("mcp__") else { return [] }
    var out = mcpGuard(tool, input)
    for k in ["code", "script", "program", "source"] {
      guard let src = input[k] as? String else { continue }
      for r in codeTextHits("python", src) {
        let m = r.name == gSettings.name ? gMcpSettings : gMcpFiles
        if !out.contains(where: { $0.name == m.name }) { out.append(m) }
      }
    }
    return out
  }
}


// MARK: - Touch ID

// Touch ID only. The sheet has no "Enter Password" button, so nobody can approve by typing.
// No sensor available (lid closed, no Touch ID keyboard) or Touch ID locked: the action is refused.
func authenticate(_ reason: String) -> Bool {
  #if TESTING
  let log = userDir + "/prompts.log"
  let line = (reason + "\n").data(using: .utf8)!
  if let h = FileHandle(forWritingAtPath: log) { h.seekToEndOfFile(); h.write(line); h.closeFile() }
  else { fm.createFile(atPath: log, contents: line) }
  return env["PASSKEY_FAKE"] == "approve"
  #else
  let ctx = LAContext()
  ctx.localizedFallbackTitle = ""
  let policy = LAPolicy.deviceOwnerAuthenticationWithBiometrics
  var err: NSError?
  guard ctx.canEvaluatePolicy(policy, error: &err) else {
    stderr("passkey: Touch ID is not available (\(err?.localizedDescription ?? "unknown")). passkey accepts "
      + "Touch ID only, so this action was not approved. Open the lid or connect a keyboard with Touch ID. "
      + "If Touch ID is locked after failed tries, unlock the Mac once with its password.")
    return false
  }
  let sem = DispatchSemaphore(value: 0)
  var ok = false
  ctx.evaluatePolicy(policy, localizedReason: reason) { success, _ in ok = success; sem.signal() }
  if sem.wait(timeout: .now() + authTimeout) == .timedOut { ctx.invalidate(); return false }
  return ok
  #endif
}

// MARK: - Signing key
// One random 256-bit key signs approval windows and the config approval. It is a mode-600 file in
// the state folder, which the built-in guard stops Claude from reading, editing or searching.
// No Keychain, so rebuilding the binary never brings up a Keychain prompt.

let keyPath = stateDir + "/window.key"

func signingKey(create: Bool) -> SymmetricKey? {
  if let d = readNoFollow(keyPath) { return d.count == 32 ? SymmetricKey(data: d) : nil }
  guard create else { return nil }
  ensureStateDir()
  let k = SymmetricKey(size: .bits256)
  let bytes = k.withUnsafeBytes { Data($0) }
  let fd = open(keyPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
  guard fd >= 0 else {  // another process made it first
    return readNoFollow(keyPath).flatMap { $0.count == 32 ? SymmetricKey(data: $0) : nil }
  }
  let n = bytes.withUnsafeBytes { write(fd, $0.baseAddress, 32) }
  close(fd)
  return n == 32 ? k : nil
}

func constantTimeEqual(_ a: String, _ b: String) -> Bool {
  a.utf8.count == b.utf8.count && zip(a.utf8, b.utf8).reduce(0, { $0 | ($1.0 ^ $1.1) }) == 0
}

func hex(_ d: some Sequence<UInt8>) -> String { d.map { String(format: "%02x", $0) }.joined() }

func hasControl(_ s: String) -> Bool {
  s.unicodeScalars.contains { $0.value < 0x20 || (0x7F...0x9F).contains($0.value) || $0.properties.generalCategory == .format }
}

// Escape control and invisible format characters so names and paths cannot drive the terminal.
func safe(_ s: String) -> String {
  var out = ""
  for u in s.unicodeScalars {
    if u.value < 0x20 || (0x7F...0x9F).contains(u.value) || u.properties.generalCategory == .format {
      out += String(format: "\\u{%04X}", u.value)
    } else { out.unicodeScalars.append(u) }
  }
  return out
}

// MARK: - Config approval (user installs)
// The user config is writable by the same user as Claude. `passkey approve` (Touch ID) stores a
// signed record of the approved files, including a copy of their bytes. When the live files differ,
// the hook still enforces the approved copy, so removing a rule or switching to window mode needs
// Touch ID. Hardened installs rely on root ownership instead.

let approvalPath = stateDir + "/approval.json"

struct Approval { let dir: String; let fingerprint: String; let files: [String: String]; let snapshot: [String: Data] }

func approvalMac(_ key: SymmetricKey, _ dir: String, _ fp: String, _ files: [String: String]) -> String {
  let body = files.keys.sorted().map { "\($0)\u{0}\(files[$0]!)" }.joined(separator: "\n")
  return hex(HMAC<SHA256>.authenticationCode(for: Data("approval|v1|\(dir)|\(fp)|\(body)".utf8), using: key))
}

func readApproval() -> Approval? {
  guard let key = signingKey(create: false), let d = readNoFollow(approvalPath),
        let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
        let dir = obj["dir"] as? String, let fp = obj["fingerprint"] as? String,
        let files = obj["files"] as? [String: String], let snap = obj["snapshot"] as? [String: String],
        let m = obj["mac"] as? String, constantTimeEqual(m, approvalMac(key, dir, fp, files)),
        snap.count == files.count
  else { return nil }
  var out: [String: Data] = [:]
  for (p, b) in snap {
    guard let data = Data(base64Encoded: b), files[p] == hex(SHA256.hash(data: data)) else { return nil }
    out[p] = data
  }
  return Approval(dir: dir, fingerprint: fp, files: files, snapshot: out)
}

func approvedConfig(_ a: Approval) -> Config? {
  try? loadConfig(from: { a.snapshot[$0] }, dir: a.dir, live: false)
}

// What changed since the last approval. A record that fails its signature counts as no record.
func changeSummary(_ cfg: Config) -> (lines: [String], changed: [String], trusted: Bool) {
  let old = readApproval()?.files
  var lines: [String] = [], changed: [String] = []
  for (path, h) in cfg.files {
    let name = safe((path as NSString).lastPathComponent)
    let state = old == nil ? "unknown" : old![path] == nil ? "new" : old![path] == h ? "unchanged" : "CHANGED"
    if state != "unchanged" { changed.append(name) }
    lines.append("  \(state.padding(toLength: 9, withPad: " ", startingAt: 0)) \(safe(path))  sha256:\(h.prefix(12))")
  }
  for path in (old ?? [:]).keys where !cfg.files.contains(where: { $0.0 == path }) {
    changed.append(safe((path as NSString).lastPathComponent) + " (removed)")
    lines.append("  removed   \(safe(path))")
  }
  return (lines, changed, old != nil)
}

func approve(_ cfg: Config, reason custom: String? = nil) -> Bool {
  let summary = changeSummary(cfg)
  let blocks = cfg.rules.filter { $0.action == "block" }.count
  let facts = "\(cfg.mode) mode, presets \(cfg.presets.isEmpty ? "none" : cfg.presets.joined(separator: ", ")), \(blocks) block and \(cfg.rules.count - blocks) ask rules"
  print("passkey config to approve (\(facts)):")
  if !summary.trusted { print("  (no earlier approval on record, so every file is listed as unknown)") }
  summary.lines.forEach { print($0) }
  for r in cfg.rules { print("    \(r.action == "block" ? "block" : r.alwaysAsk ? "ask!" : "ask  ")  \(safe(r.name))") }
  let what = !summary.trusted ? "first approval" : summary.changed.isEmpty ? "no file changes" : "changed: " + summary.changed.joined(separator: ", ")
  let reason = (custom.map { $0 + " " } ?? "approve the passkey config: ") + "\(facts); \(what). Check the terminal for details."
  guard authenticate(reason) else { return false }
  if cfg.hardened { return true }  // root ownership protects hardened configs; nothing to store
  guard let key = signingKey(create: true) else { stderr("passkey: could not create the signing key in \(stateDir)"); return false }
  var files: [String: String] = [:], snap: [String: String] = [:]
  for (p, h) in cfg.files { files[p] = h; snap[p] = cfg.raw[p]?.base64EncodedString() ?? "" }
  let record: [String: Any] = ["dir": cfg.dir, "fingerprint": cfg.fingerprint, "files": files, "snapshot": snap,
                               "mac": approvalMac(key, cfg.dir, cfg.fingerprint, files)]
  ensureStateDir()
  guard let d = try? JSONSerialization.data(withJSONObject: record, options: [.prettyPrinted, .sortedKeys]),
        (try? d.write(to: URL(fileURLWithPath: approvalPath), options: .atomic)) != nil
  else { stderr("passkey: could not write \(approvalPath)"); return false }
  try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: approvalPath)
  return true
}

// MARK: - Effective policy

let builtinGuard = builtinRules(guardJSON, "built-in guard")
let builtinStripe = builtinRules(stripeJSON, "built-in stripe")

struct Policy {
  var rules: [Rule]
  var mode = "per-call"
  var windowMinutes = 15.0
  var presets: [String] = []
  var state = "approved"     // approved | hardened | not approved | changed | config error: ...
  var team: TeamPolicy? = nil  // the verified team policy that was merged in, if any
  var degraded: Bool { state != "approved" && state != "hardened" }
}

// The audit line for a team policy on disk that was not applied, for the hook to write. nil when there is nothing to report.
var teamPolicyProblem: String? = nil

// The local policy with the team policy merged in. The merge only adds protection.
func currentPolicy() -> Policy {
  var p = localPolicy()
  if let t = loadTeamPolicy() { mergeTeam(&p, t) }
  return p
}

func localPolicy() -> Policy {
  var current: Config? = nil, problem: String? = nil
  do { current = try loadConfig() } catch { problem = "config error: \(error)" }
  if let c = current, c.hardened {
    return Policy(rules: builtinGuard + c.rules, mode: c.mode, windowMinutes: c.windowMinutes, presets: c.presets, state: "hardened")
  }
  let approval = readApproval()
  if let c = current, let a = approval, a.fingerprint == c.fingerprint {
    return Policy(rules: builtinGuard + c.rules, mode: c.mode, windowMinutes: c.windowMinutes, presets: c.presets, state: "approved")
  }
  // Degraded: what you approved last (or the built-in Stripe rules), plus whatever the live files
  // add, in per-call mode. Rules only ever add checks, so the union is never weaker than either.
  var p = Policy(rules: builtinGuard)
  if let a = approval, let old = approvedConfig(a) { p.rules += old.rules; p.presets = old.presets }
  else { p.rules += builtinStripe; p.presets = ["stripe (built-in)"] }
  if let c = current { p.rules += c.rules; p.presets += c.presets.filter { !p.presets.contains($0) } }
  p.state = problem ?? (approval == nil ? "not approved" : "changed since the last approval")
  return p
}

// MARK: - Approval window (window mode)
// After one Touch ID, "auth" actions in the same Claude session pass for N minutes. The window is a
// token file signed with the key above, so writing a token file without the key opens nothing.
// Blocked actions never pass.

func tokenPath(_ session: String) -> String {
  stateDir + "/" + hex(SHA256.hash(data: Data(session.utf8))).prefix(32) + ".token"
}

func mac(_ key: SymmetricKey, _ session: String, _ expiry: Int) -> String {
  hex(HMAC<SHA256>.authenticationCode(for: Data("v1|\(session)|\(expiry)".utf8), using: key))
}

func windowOpen(_ session: String, maxSeconds: Double) -> Bool {
  guard let key = signingKey(create: false),
        let raw = readNoFollow(tokenPath(session)).flatMap({ String(data: $0, encoding: .utf8) })
  else { return false }
  let parts = raw.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: " ")
  guard parts.count == 2, let expiry = Int(parts[0]), constantTimeEqual(mac(key, session, expiry), String(parts[1]))
  else { return false }
  let t = now()
  return Double(expiry) > t && Double(expiry) - t <= maxSeconds + 1
}

func openWindow(_ session: String, seconds: Double) {
  guard let key = signingKey(create: true) else { stderr("passkey: no signing key, window not opened"); return }
  ensureStateDir()
  let expiry = Int(now() + seconds)
  fm.createFile(atPath: tokenPath(session), contents: "\(expiry) \(mac(key, session, expiry))".data(using: .utf8),
                attributes: [.posixPermissions: 0o600])
}

// Timing budget. Claude Code kills the hook at 75 s, and a killed hook does not block,
// so lock wait + prompt must finish well before that. A watchdog exits 2 at 70 s regardless.
let hookTimeout = 75
let lockWait = 15.0
let authTimeout = 45.0
let watchdog = 70.0

func withLock(_ body: () -> Int32) -> Int32 {
  try? fm.createDirectory(atPath: stateDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
  let fd = open(stateDir + "/.lock", O_CREAT | O_RDWR, 0o600)
  guard fd >= 0 else { stderr("passkey: cannot open the lock file, blocking"); return 2 }
  defer { flock(fd, LOCK_UN); close(fd) }
  let deadline = Date().addingTimeInterval(lockWait)
  while flock(fd, LOCK_EX | LOCK_NB) != 0 {
    if Date() > deadline {
      stderr("Blocked by passkey: another Touch ID prompt is still open. Wait for the user, then retry.")
      return 2
    }
    usleep(100_000)
  }
  return body()
}

// MARK: - Hook

// True while another hook holds the lock, which means a Touch ID sheet is on screen.
func promptOpen() -> Bool {
  let fd = open(stateDir + "/.lock", O_RDWR | O_NOFOLLOW)
  guard fd >= 0 else { return false }
  defer { close(fd) }
  if flock(fd, LOCK_SH | LOCK_NB) == 0 { flock(fd, LOCK_UN); return false }
  return true
}

// The decision first; only then, and only on a Mac that is in a team (or has an MDM enrollment
// token waiting), a detached `passkey team sync` at most once an hour. It never delays the decision.
func runHook() -> Int32 {
  let code = runHookCore()
  backgroundSyncIfDue()
  return code
}

func runHookCore() -> Int32 {
  let hookStart = Date()
  // A hook killed by a catchable signal would otherwise end with a non-2 status, which Claude Code
  // treats as "allow". Turn every catchable termination into a block. SIGKILL cannot be caught, so
  // commands that can stop processes (kill, or anything the guard cannot see into) are refused
  // while a Touch ID sheet is open.
  for sig in [SIGTERM, SIGINT, SIGHUP, SIGQUIT, SIGPIPE, SIGALRM, SIGUSR1, SIGUSR2] {
    signal(sig) { _ in _exit(2) }
  }
  DispatchQueue.global().asyncAfter(deadline: .now() + watchdog) {
    stderr("Blocked by passkey: timed out waiting for Touch ID."); exit(2)
  }
  let data = FileHandle.standardInput.readDataToEndOfFile()
  guard let event = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
    // Claude Code always sends JSON. Input that cannot be read cannot be checked, so it is refused.
    stderr("Blocked by passkey: could not read the hook input."); return 2
  }
  let tool = event["tool_name"] as? String ?? ""
  if let raw = event["tool_input"], !(raw is [String: Any]), !(raw is NSNull) {
    stderr("Blocked by passkey: could not read the tool input."); return 2
  }
  let input = event["tool_input"] as? [String: Any] ?? [:]
  // a Bash call always carries its command as text
  if tool == "Bash" && !(input["command"] is String) {
    stderr("Blocked by passkey: could not read the tool input."); return 2
  }
  let sessionId = (event["session_id"] as? String).flatMap { $0.isEmpty ? nil : $0 }
  let session = sessionId ?? "unknown"
  let sid = String(session.prefix(8))

  // Tools that type a command into a shell also get the Bash rules, so moving a command to a
  // terminal tool cannot dodge a shell rule. Their own rules still apply too.
  let shellCmd = shellText(tool, input)
  let shell = tool != "Bash" && shellCmd != nil
  // shell tools are checked as the one command they run
  let shellInput: [String: Any] = shell ? ["command": shellCmd!] : input
  // relative paths in the call resolve against the folder it runs in
  for c in [shell ? input["cwd"] : nil, event["cwd"]] {
    if let d = c as? String, d.hasPrefix("/") { eventCwd = d; break }
  }
  if let cmd = shellCmd ?? (tool == "PowerShell" ? "" : nil) {
    let g = shellGuard(cmd)
    if (g.signal || g.opaque || tool == "PowerShell") && promptOpen() {
      audit("BLOCKED[\(sid)] \(shortTool(tool)) :: kill-during-prompt")
      stderr("Blocked by passkey: a Touch ID prompt is open, so commands that can stop processes wait until it is answered; retry after.")
      return 2
    }
  }

  let policy = currentPolicy()
  if let line = teamPolicyProblem { audit(line) }
  let note = policy.degraded ? " [passkey \(policy.state); using the last approved rules. Run `passkey approve` in your terminal.]" : ""
  var hits: [(rule: Rule, as: String)] = []
  for r in policy.rules {
    if matches(r, tool: tool, input: input) { hits.append((r, tool)) }
    else if shell && matches(r, tool: "Bash", input: shellInput) { hits.append((r, "Bash")) }
  }
  for r in codeGuardHits(tool: tool, input: shell ? shellInput : input, shell: shell) where !hits.contains(where: { $0.rule.name == r.name }) {
    hits.append((r, tool == "Bash" || shell ? "Bash" : tool))
  }
  if let b = hits.first(where: { $0.rule.action == "block" }) {
    audit("BLOCKED[\(sid)] \(shortTool(tool)) :: \(b.rule.name)")
    stderr("Blocked by passkey (\(b.rule.reason)). This action is never allowed from Claude. "
      + "Do it yourself, or change the rule \"\(b.rule.name)\" in the passkey config." + note)
    return 2
  }
  let authHits = hits.filter { $0.rule.action == "auth" }
  guard let a = authHits.first else { return 0 }

  var what = label(a.rule, tool: a.as, input: a.as == "Bash" && shell ? shellInput : input)
  if a.as != tool { what += " (via \(shortTool(tool)))" }
  let alwaysAsk = authHits.contains { $0.rule.alwaysAsk }
  var names: [String] = []
  for h in authHits where !names.contains(h.rule.name) { names.append(h.rule.name) }
  // A team approval channel other than Touch ID applies to every rule, or to the rules the policy names.
  // Passkey's own protection (guard-*) always needs local Touch ID: a remote approver never unlocks it.
  var channel = "touchid"
  let selfProtection = names.contains { $0.hasPrefix("guard-") }
  if !selfProtection, let t = policy.team, t.channel != "touchid", t.channelRules == nil || names.contains(where: { t.channelRules!.contains($0) }) {
    channel = t.channel
  }
  // no session id: no window to scope an approval to, so ask every time. A phone or two-person approval
  // is never covered by a window, and never opens one.
  let windowed = policy.mode == "window" && !alwaysAsk && sessionId != nil && channel == "touchid"
  let seconds = policy.windowMinutes * 60

  // an open window needs no lock, so routine actions do not queue behind a Touch ID sheet
  if windowed && windowOpen(session, maxSeconds: seconds) {
    audit("APPROVED-WINDOW[\(sid)] \(what)")
    return 0
  }
  return withLock {
    if windowed && windowOpen(session, maxSeconds: seconds) {
      audit("APPROVED-WINDOW[\(sid)] \(what)")
      return 0
    }
    let who = projectLabel().map { "Claude in \($0)" } ?? "Claude (session \(sid))"
    var reason = "\(who) wants to \(what)."
    if windowed { reason += " Approving also allows routine actions in this session for \(Int(policy.windowMinutes)) min." }
    if channel != "touchid", let t = policy.team {
      reason += channel == "two_person" ? " A second person must also approve on their phone." : " You can also approve on a phone."
      let budget = watchdog - Date().timeIntervalSince(hookStart) - 4
      let r = teamApproval(reason: reason, what: what, names: names, sid: sid, channel: channel,
                           timeout: min(t.timeout, 55, budget))
      switch r.outcome {
      case "touchid", "phone":
        if windowed { openWindow(session, seconds: seconds) }
        audit(r.outcome == "phone" ? "APPROVED-PHONE[\(sid)] \(what)" : "APPROVED[\(sid)] \(what)")
        return 0
      case "two":
        audit("APPROVED-TWO[\(sid)] \(what)")
        return 0
      case "phone-denied":
        audit("DENIED-PHONE[\(sid)] \(what)")
        stderr("Blocked by passkey: an approver denied \"\(what)\" on their phone." + note)
        return 2
      case "no-second":
        audit("DENIED[\(sid)] \(what) (no second approver)")
        stderr("Blocked by passkey: \"\(what)\" needs a second approver on a phone, and none approved in time." + note)
        return 2
      default:
        audit("DENIED[\(sid)] \(what)")
        stderr("Blocked by passkey: Touch ID was not confirmed for \"\(what)\". Ask the user to approve, then retry." + note)
        return 2
      }
    }
    if authenticate(reason) {
      if windowed { openWindow(session, seconds: seconds) }
      audit("APPROVED[\(sid)] \(what)")
      return 0
    }
    audit("DENIED[\(sid)] \(what)")
    stderr("Blocked by passkey: Touch ID was not confirmed for \"\(what)\". Ask the user to approve, then retry." + note)
    return 2
  }
}

// MARK: - Settings.json install

let hookMatcher = "Bash|Monitor|PowerShell|Edit|Write|MultiEdit|NotebookEdit|Read|Grep|Glob|mcp__.*"

func settingsPath() -> String {
  #if TESTING
  return userDir + "/settings.json"
  #else
  return fm.homeDirectoryForCurrentUser.path + "/.claude/settings.json"
  #endif
}

func editSettings(_ change: (inout [String: Any]) -> Void) throws {
  let path = settingsPath()
  var s: [String: Any] = [:]
  if let d = fm.contents(atPath: path) {
    guard let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any] else {
      throw ConfigError(description: "\(path) is not valid JSON; fix it first")
    }
    s = obj
    let bak = path + ".bak-passkey"   // keep the first backup: it is the pre-passkey original
    if !fm.fileExists(atPath: bak) {
      fm.createFile(atPath: bak, contents: d, attributes: [.posixPermissions: 0o600])
    }
  }
  change(&s)
  let out = try JSONSerialization.data(withJSONObject: s, options: [.prettyPrinted, .withoutEscapingSlashes])
  try out.write(to: URL(fileURLWithPath: path), options: .atomic)
}

func isOurs(_ entry: Any) -> Bool {
  ((entry as? [String: Any])?["hooks"] as? [[String: Any]] ?? [])
    .contains { c in
      let cmd = c["command"] as? String ?? ""
      return cmd.hasSuffix("passkey' hook") || cmd.hasSuffix("passkey hook")
    }
}

let denyRules = ["Edit(~/.claude/passkey/**)", "Edit(/usr/local/etc/passkey/**)",
                 "Edit(/usr/local/libexec/passkey/**)", "Read(~/.claude/passkey/state/**)"]

func installHook(_ binary: String) throws {
  guard !binary.contains("'"), binary.hasPrefix("/") else {
    throw ConfigError(description: "install-hook needs an absolute binary path without quotes")
  }
  try editSettings { s in
    var hooks = s["hooks"] as? [String: Any] ?? [:]
    var pre = (hooks["PreToolUse"] as? [Any] ?? []).filter { !isOurs($0) }
    pre.insert(["matcher": hookMatcher,
                "hooks": [["type": "command", "command": "'\(binary)' hook", "timeout": hookTimeout]]], at: 0)
    hooks["PreToolUse"] = pre
    s["hooks"] = hooks
    var perms = s["permissions"] as? [String: Any] ?? [:]
    var deny = perms["deny"] as? [String] ?? []
    for r in denyRules where !deny.contains(r) { deny.append(r) }
    perms["deny"] = deny
    s["permissions"] = perms
  }
  print("passkey: hook registered in \(settingsPath()) (backup: settings.json.bak-passkey)")
}

func uninstallHook() throws {
  try editSettings { s in
    var hooks = s["hooks"] as? [String: Any] ?? [:]
    hooks["PreToolUse"] = (hooks["PreToolUse"] as? [Any] ?? []).filter { !isOurs($0) }
    s["hooks"] = hooks
    if var perms = s["permissions"] as? [String: Any] {
      perms["deny"] = (perms["deny"] as? [String] ?? []).filter { !denyRules.contains($0) }
      s["permissions"] = perms
    }
  }
  print("passkey: hook removed from \(settingsPath())")
}

// MARK: - Team
// Team plan client. A Mac with no team.json and no managed enrollment token never touches the network.
// Enrolled Macs talk only to https://passkeyforai.com: audit lines (action summary, rule name, decision,
// session id, time), the device name and the version, plus approval requests. Never file contents,
// command output or prompts. State lives in ~/.claude/passkey/team/, which the built-in guard protects.

let passkeyVersion = "1.1"
let teamPrivacy = "With Team enrolled, passkey sends the audit log lines (the action summary, rule name, decision, session id and time), "
  + "the device name and the version to passkeyforai.com, plus approval requests. It never sends file contents, command output or prompts. "
  + "A Mac without Team sends nothing."

#if TESTING
// Tests talk to a fake server on this machine and never to the real one.
let teamBase: String = {
  if let u = env["PASSKEY_TEAM_URL"], u.hasPrefix("http://127.0.0.1") || u.hasPrefix("https://") {
    return u.hasSuffix("/") ? String(u.dropLast()) : u
  }
  return "http://127.0.0.1:1"
}()
#else
let teamBase = "https://passkeyforai.com"
#endif

let mdmDomain = "com.passkeyforai.passkey"

struct TeamConfig { let key: String; let device: String; let memberId: String? }

struct TeamPolicy {
  var team = "", version = 0
  var mode: String? = nil
  var windowMinutes: Double? = nil
  var presets: [String] = []
  var rules: [Rule] = []
  var channel = "touchid"
  var channelRules: [String]? = nil   // nil: every rule
  var timeout = 60.0
  var ship = true
}

func hostLabel() -> String {
  var buf = [CChar](repeating: 0, count: 256)
  gethostname(&buf, 255)
  var h = String(cString: buf)
  if h.hasSuffix(".local") { h = String(h.dropLast(6)) }
  return h.isEmpty ? "mac" : h
}

func cleanLabel(_ s: String) -> String {
  String(s.unicodeScalars.filter { $0.value >= 0x20 && $0.value != 0x7F }.map(Character.init).prefix(80))
}

func jsonObject(_ d: Data) -> [String: Any]? { (try? JSONSerialization.jsonObject(with: d)) as? [String: Any] }

func loadTeamConfig() -> TeamConfig? {
  for path in [systemDir + "/team.json", teamDir + "/team.json"] {
    guard let d = readNoFollow(path), let o = jsonObject(d), let key = o["key"] as? String, key.hasPrefix("pkm_") else { continue }
    let dev = (o["device"] as? String).map(cleanLabel).flatMap { $0.isEmpty ? nil : $0 } ?? hostLabel()
    return TeamConfig(key: key, device: dev, memberId: o["member_id"] as? String)
  }
  return nil
}

// Write a mode-600 file by way of a temporary name, so a reader never sees half a file.
func writePrivate(_ path: String, _ data: Data) -> Bool {
  try? fm.createDirectory(atPath: (path as NSString).deletingLastPathComponent, withIntermediateDirectories: true,
                          attributes: [.posixPermissions: 0o700])
  let tmp = path + ".tmp\(getpid())"
  unlink(tmp)
  let fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
  guard fd >= 0 else { return false }
  let n = data.withUnsafeBytes { write(fd, $0.baseAddress, data.count) }
  close(fd)
  guard n == data.count, rename(tmp, path) == 0 else { unlink(tmp); return false }
  return true
}

func fileSize(_ path: String) -> Int {
  ((try? fm.attributesOfItem(atPath: path))?[.size] as? NSNumber)?.intValue ?? 0
}

func lastSyncStamp() -> Double? {
  readNoFollow(teamDir + "/sync.stamp").flatMap { String(data: $0, encoding: .utf8) }
    .flatMap { Double($0.trimmingCharacters(in: .whitespacesAndNewlines)) }
}
func writeStamp() { _ = writePrivate(teamDir + "/sync.stamp", Data("\(Int(now()))\n".utf8)) }

// MARK: Managed enrollment (MDM)

// A cheap check for the hook: is a managed preference file for passkey on this Mac?
func mdmPlistPresent() -> Bool {
  #if TESTING
  return env["PASSKEY_MDM_TOKEN"] != nil
  #else
  return ["/Library/Managed Preferences/\(mdmDomain).plist",
          "/Library/Managed Preferences/\(NSUserName())/\(mdmDomain).plist"].contains { fm.fileExists(atPath: $0) }
  #endif
}

// Only a forced (managed) preference counts, so a user-level default cannot enroll a Mac.
func mdmEnrollToken() -> String? {
  #if TESTING
  if let t = env["PASSKEY_MDM_TOKEN"], t.hasPrefix("pke_") { return t }
  return nil
  #else
  let key = "TeamEnrollToken" as CFString, dom = mdmDomain as CFString
  guard CFPreferencesAppValueIsForced(key, dom), let v = CFPreferencesCopyAppValue(key, dom) as? String,
        v.hasPrefix("pke_") else { return nil }
  return v
  #endif
}

// MARK: HTTP

final class NoRedirect: NSObject, URLSessionTaskDelegate {
  func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                  newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) { completionHandler(nil) }
}

enum TeamNet {
  static let session: URLSession = {
    let c = URLSessionConfiguration.ephemeral
    c.waitsForConnectivity = false
    c.httpCookieStorage = nil
    return URLSession(configuration: c, delegate: NoRedirect(), delegateQueue: nil)
  }()
}

struct HTTPResult { let status: Int; let json: [String: Any]? }

final class ResultBox { let lock = NSLock(); var value: HTTPResult? = nil }

// nil when the server cannot be reached. Redirects are refused so a bearer key never leaves the host.
func teamHTTP(_ method: String, _ path: String, bearer: String, body: [String: Any]? = nil, timeout: TimeInterval) -> HTTPResult? {
  guard let url = URL(string: teamBase + path) else { return nil }
  var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: timeout)
  req.httpMethod = method
  req.setValue("Bearer " + bearer, forHTTPHeaderField: "Authorization")
  req.setValue("application/json", forHTTPHeaderField: "Accept")
  req.setValue("passkey/\(passkeyVersion)", forHTTPHeaderField: "User-Agent")
  if let b = body {
    guard let d = try? JSONSerialization.data(withJSONObject: b) else { return nil }
    req.httpBody = d
    req.setValue("application/json", forHTTPHeaderField: "Content-Type")
  }
  let box = ResultBox()
  let sem = DispatchSemaphore(value: 0)
  let task = TeamNet.session.dataTask(with: req) { data, resp, err in
    if err == nil, let h = resp as? HTTPURLResponse {
      box.lock.lock(); box.value = HTTPResult(status: h.statusCode, json: data.flatMap(jsonObject)); box.lock.unlock()
    }
    sem.signal()
  }
  task.resume()
  if sem.wait(timeout: .now() + timeout + 2) == .timedOut { task.cancel() }
  box.lock.lock(); defer { box.lock.unlock() }
  return box.value
}

// MARK: Policy

func teamLicense() -> LicenseState {
  guard let d = readNoFollow(teamDir + "/license.json") else { return .none }
  let s = parseLicense(d)
  switch s {
  case .valid(let l), .expired(let l): return l.plan == "team" ? s : .invalid("not a team license")
  default: return s
  }
}

func parsePolicyBody(_ body: String, team: String, version: Int) throws -> TeamPolicy {
  guard let o = jsonObject(Data(body.utf8)) else { throw ConfigError(description: "the policy body is not a JSON object") }
  var p = TeamPolicy(); p.team = team; p.version = version
  if let m = o["mode"], !(m is NSNull) {
    guard let m = m as? String, m == "always" || m == "window" else { throw ConfigError(description: "bad policy mode") }
    p.mode = m
  }
  if let w = o["window_minutes"], !(w is NSNull) {
    guard let w = w as? NSNumber, !isBool(w), w.doubleValue >= 1, w.doubleValue <= 120 else { throw ConfigError(description: "bad policy window_minutes") }
    p.windowMinutes = w.doubleValue
  }
  if let ps = o["presets"] {
    guard let a = ps as? [String], a.allSatisfy({ presetNames.contains($0) }) else { throw ConfigError(description: "bad policy presets") }
    p.presets = a
  }
  p.rules = try parseRuleList(o["rules"], "team policy")
  if let ap = o["approval"] {
    guard let ap = ap as? [String: Any] else { throw ConfigError(description: "bad policy approval") }
    if let c = ap["channel"] {
      guard let c = c as? String, ["touchid", "touchid_or_phone", "two_person"].contains(c) else { throw ConfigError(description: "bad approval channel") }
      p.channel = c
    }
    if let r = ap["rules"] {
      if let s = r as? String, s == "all" { p.channelRules = nil }
      else if let a = r as? [String] { p.channelRules = a }
      else { throw ConfigError(description: "bad approval rules") }
    }
    if let t = ap["timeout_seconds"] {
      guard let t = t as? NSNumber, !isBool(t), t.doubleValue >= 10, t.doubleValue <= 120 else { throw ConfigError(description: "bad approval timeout") }
      p.timeout = t.doubleValue
    }
  }
  if let a = o["audit"] {
    guard let a = a as? [String: Any] else { throw ConfigError(description: "bad policy audit") }
    if let s = a["ship"] {
      guard let n = s as? NSNumber, isBool(n) else { throw ConfigError(description: "bad audit ship") }
      p.ship = n.boolValue
    }
  }
  return p
}

// A delivery is {team, version, body, sig}. It counts only when the license is a valid team license,
// the signature verifies against the built-in key and the team is the license's team.
// silent: the problem is routine (no valid license), so it is not audited.
func verifyDelivery(_ d: [String: Any]) -> (policy: TeamPolicy?, why: String, silent: Bool) {
  guard case .valid(let lic) = teamLicense() else { return (nil, "no valid team license", true) }
  guard let team = d["team"] as? String, let version = (d["version"] as? NSNumber).map({ $0.intValue }),
        let body = d["body"] as? String, let sigB = d["sig"] as? String, let sig = Data(base64Encoded: sigB) else {
    return (nil, "the policy is missing fields", false)
  }
  let msg = Data("passkey-policy|v1|\(team)|\(version)|\(hex(SHA256.hash(data: Data(body.utf8))))".utf8)
  guard let keyData = Data(base64Encoded: licensePublicKey), let key = try? Curve25519.Signing.PublicKey(rawRepresentation: keyData),
        key.isValidSignature(sig, for: msg) else { return (nil, "the policy signature does not match", false) }
  guard team == lic.id else { return (nil, "the policy is for another team", false) }
  do { return (try parsePolicyBody(body, team: team, version: version), "", false) }
  catch { return (nil, "\(error)", false) }
}

func loadTeamPolicy() -> TeamPolicy? {
  guard let data = readNoFollow(teamDir + "/policy.json") else { return nil }
  guard let d = jsonObject(data) else { teamPolicyProblem = "TEAM-POLICY-REJECTED policy.json is not a JSON object"; return nil }
  let r = verifyDelivery(d)
  if r.policy == nil && !r.silent { teamPolicyProblem = "TEAM-POLICY-REJECTED \(safe(r.why))" }
  return r.policy
}

func loadPresetRules(_ name: String) -> [Rule]? {
  for dir in uniq([configDir(), userDir, systemDir]) {
    guard let d = readNoFollow("\(dir)/presets/\(name).json"), let o = jsonObject(d),
          let rules = try? parseRuleList(o["rules"], "preset \(name)") else { continue }
    return rules
  }
  return name == "stripe" ? builtinStripe : nil
}

// The merge only ever adds protection: more rules and presets, a tighter mode, a shorter window.
func mergeTeam(_ p: inout Policy, _ t: TeamPolicy) {
  p.team = t
  if t.mode == "always" { p.mode = "per-call" }
  if p.mode == "window", let w = t.windowMinutes { p.windowMinutes = min(p.windowMinutes, w) }
  for name in t.presets where !p.presets.contains(name) {
    guard let rules = loadPresetRules(name) else {
      teamPolicyProblem = "TEAM-POLICY-IGNORED preset \(name) is not installed on this Mac"; continue
    }
    let have = Set(p.rules.map { $0.name })
    p.rules += rules.filter { !have.contains($0.name) }
    p.presets.append(name + " (team)")
  }
  p.rules += t.rules
}

// MARK: Sync

func teamStatusLine(_ cfg: TeamConfig) -> String {
  var s = "enrolled as \(safe(cfg.device))"
  if case .valid(let l) = teamLicense() { s += ", \(l.seats) seat\(l.seats == 1 ? "" : "s") until \(isoDay(l.expires ?? 0))" }
  return s
}

// Audit lines after ship.offset, as the sync body wants them. A log smaller than the offset was
// truncated or replaced, so shipping starts again at 0. With shipping off the offset moves to the end.
func collectAudit(ship: Bool) -> (lines: [[String: Any]], next: Int, size: Int) {
  let size = fileSize(auditLog)
  var off = readNoFollow(teamDir + "/ship.offset").flatMap { String(data: $0, encoding: .utf8) }
    .flatMap { Int($0.trimmingCharacters(in: .whitespacesAndNewlines)) } ?? 0
  if off < 0 || off > size { off = 0 }
  if !ship { return ([], size, size) }
  guard size > off, let h = FileHandle(forReadingAtPath: auditLog) else { return ([], off, size) }
  defer { h.closeFile() }
  h.seek(toFileOffset: UInt64(off))
  let maxBytes = 200_000
  let data = h.readData(ofLength: min(size - off, maxBytes))
  guard let lastNL = data.lastIndex(of: 10) else { return ([], data.count >= maxBytes ? off + data.count : off, size) }
  let fmt = ISO8601DateFormatter()
  var lines: [[String: Any]] = [], consumed = 0, shipped = 0
  for raw in data[data.startIndex...lastNL].split(separator: 10, omittingEmptySubsequences: false).dropLast() {
    if lines.count >= 500 || shipped + raw.count > maxBytes { break }
    consumed += raw.count + 1
    let text = String(decoding: raw, as: UTF8.self)
    guard let sp = text.firstIndex(of: " "), let date = fmt.date(from: String(text[..<sp])) else { continue }
    let rest = String(text[text.index(after: sp)...].prefix(600))
    shipped += rest.utf8.count
    lines.append(["ts": Int(date.timeIntervalSince1970), "line": rest])
  }
  return (lines, off + consumed, size)
}

func saveTeamConfig(key: String, memberId: String?) -> Bool {
  var o: [String: Any] = ["key": key, "device": hostLabel()]
  if let m = memberId { o["member_id"] = m }
  guard let d = try? JSONSerialization.data(withJSONObject: o, options: [.prettyPrinted, .sortedKeys]) else { return false }
  // a new membership starts shipping from now; earlier log lines stay on this Mac
  let fresh = loadTeamConfig()?.key != key
  guard writePrivate(teamDir + "/team.json", d) else { return false }
  if fresh {
    unlink(teamDir + "/policy.json"); unlink(teamDir + "/license.json")
    _ = writePrivate(teamDir + "/ship.offset", Data("\(fileSize(auditLog))\n".utf8))
  }
  return true
}

// nil on success, or a message to show.
func teamEnroll(token: String) -> String? {
  let label = cleanLabel("\(NSUserName())@\(hostLabel())")
  guard let r = teamHTTP("POST", "/api/team/enroll", bearer: token, body: ["label": label], timeout: 15) else {
    return "could not reach the team server (\(teamBase)). Check the network and try again."
  }
  switch r.status {
  case 200, 201:
    guard let key = r.json?["key"] as? String, key.hasPrefix("pkm_") else { return "the server sent no member key" }
    guard saveTeamConfig(key: key, memberId: r.json?["member_id"] as? String) else { return "could not write \(teamDir)/team.json" }
    audit("TEAM-ENROLLED \(safe(label))")
    return nil
  case 401, 403: return "that enrollment token is not valid (revoked or rotated). Ask your team admin for a new one."
  case 402: return "the team has no free seat. Ask your team admin to add seats or remove a member."
  case 409: return "a member named \(safe(label)) already exists. Use `passkey team join <member key>` with its key, or ask your admin to remove it."
  default: return "enrollment failed (HTTP \(r.status))."
  }
}

func teamSync(background: Bool) -> Int32 {
  try? fm.createDirectory(atPath: teamDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
  let lockFd = open(teamDir + "/sync.lock", O_CREAT | O_RDWR, 0o600)
  if lockFd >= 0 {
    if flock(lockFd, LOCK_EX | LOCK_NB) != 0 {
      if !background { stderr("passkey: another team sync is running") }
      return background ? 0 : 1
    }
  }
  defer { if lockFd >= 0 { flock(lockFd, LOCK_UN); close(lockFd) } }
  writeStamp()
  func say(_ s: String) { if !background { print(s) } }
  func fail(_ s: String) -> Int32 { if !background { stderr("passkey: " + s) }; return 1 }

  var cfg = loadTeamConfig()
  if cfg == nil {
    guard let token = mdmEnrollToken() else {
      return fail("this Mac is not in a team. Run `passkey team join <member key>` or `passkey team enroll <enroll token>`.")
    }
    if let err = teamEnroll(token: token) { return fail(err) }
    cfg = loadTeamConfig()
  }
  guard let cfg = cfg else { return fail("could not read the team settings") }

  var stored: TeamPolicy? = nil
  if let d = readNoFollow(teamDir + "/policy.json").flatMap(jsonObject) { stored = verifyDelivery(d).policy }
  let ship = stored?.ship ?? true
  var total = 0

  for _ in 0..<20 {
    let batch = collectAudit(ship: ship)
    let body: [String: Any] = ["device": cfg.device, "client": passkeyVersion, "policy_version": stored?.version ?? 0, "audit": batch.lines]
    guard let r = teamHTTP("POST", "/api/team/sync", bearer: cfg.key, body: body, timeout: 20) else {
      return fail("could not reach the team server (\(teamBase)). The cached license keeps working until it ends.")
    }
    if r.status == 401 || r.status == 403 {
      return fail("the team server rejected this Mac's member key (removed or rotated). Ask your team admin for a new key.")
    }
    guard r.status == 200, let j = r.json else { return fail("team sync failed (HTTP \(r.status)).") }

    if let lic = j["license"] as? [String: Any], let d = try? JSONSerialization.data(withJSONObject: lic, options: [.sortedKeys]) {
      let st = parseLicense(d)
      if case .valid(let l) = st, l.plan == "team" { _ = writePrivate(teamDir + "/license.json", d) }
      else { audit("TEAM-LICENSE-REJECTED \(safe(licenseSummary(st)))"); say("team license from the server was refused") }
    }
    if let pol = j["policy"] as? [String: Any], let d = try? JSONSerialization.data(withJSONObject: pol, options: [.sortedKeys]) {
      let v = verifyDelivery(pol)
      if let p = v.policy { _ = writePrivate(teamDir + "/policy.json", d); stored = p; say("team policy version \(p.version) installed") }
      else { audit("TEAM-POLICY-REJECTED \(safe(v.why))"); say("team policy was refused: \(safe(v.why))") }
    }
    _ = writePrivate(teamDir + "/ship.offset", Data("\(batch.next)\n".utf8))
    total += batch.lines.count
    if !ship || batch.next >= batch.size || batch.lines.isEmpty { break }
  }
  say("team sync done: \(total) audit line\(total == 1 ? "" : "s") sent. \(teamStatusLine(cfg))")
  return 0
}

// Hourly, after the decision, detached from the hook (its own session, no shared pipes).
func spawnDetached(_ args: [String]) {
  let exe = Bundle.main.executablePath ?? CommandLine.arguments[0]
  var attr: posix_spawnattr_t? = nil
  posix_spawnattr_init(&attr)
  posix_spawnattr_setflags(&attr, Int16(0x0400 | 0x4000))  // POSIX_SPAWN_SETSID | POSIX_SPAWN_CLOEXEC_DEFAULT
  var fa: posix_spawn_file_actions_t? = nil
  posix_spawn_file_actions_init(&fa)
  for fd in 0...2 { posix_spawn_file_actions_addopen(&fa, Int32(fd), "/dev/null", fd == 0 ? O_RDONLY : O_WRONLY, 0) }
  var argv: [UnsafeMutablePointer<CChar>?] = ([exe] + args).map { strdup($0) } + [nil]
  var pid: pid_t = 0
  _ = posix_spawn(&pid, exe, &fa, &attr, argv, environ)
  for p in argv { free(p) }
  argv = []
  posix_spawn_file_actions_destroy(&fa)
  posix_spawnattr_destroy(&attr)
}

func backgroundSyncIfDue() {
  #if TESTING
  if getenv("PASSKEY_NO_BGSYNC") != nil { return }  // most tests must not race a detached sync
  #endif
  guard loadTeamConfig() != nil || mdmPlistPresent() else { return }
  let t = now()
  if let last = lastSyncStamp(), abs(t - last) < 3600 { return }
  try? fm.createDirectory(atPath: teamDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
  writeStamp()
  spawnDetached(["team", "sync", "--background"])
}

// MARK: Approval channels

// The Touch ID sheet. Real builds use LAContext; tests fake it with PASSKEY_FAKE (approve, deny, or
// wait: stay open until a phone answer dismisses it).
final class TouchSheet {
  private let sem = DispatchSemaphore(value: 0)
  private let lock = NSLock()
  private var _ok = false, _done = false
  private(set) var available = true
  var ok: Bool { lock.lock(); defer { lock.unlock() }; return _ok }
  #if !TESTING
  private let ctx = LAContext()
  #endif

  init(reason: String) {
    #if TESTING
    let log = userDir + "/prompts.log"
    let line = (reason + "\n").data(using: .utf8)!
    if let h = FileHandle(forWritingAtPath: log) { h.seekToEndOfFile(); h.write(line); h.closeFile() }
    else { fm.createFile(atPath: log, contents: line) }
    switch env["PASSKEY_FAKE"] {
    case "approve": _ok = true; sem.signal()
    case "wait": break
    default: sem.signal()
    }
    #else
    ctx.localizedFallbackTitle = ""
    let policy = LAPolicy.deviceOwnerAuthenticationWithBiometrics
    var err: NSError?
    guard ctx.canEvaluatePolicy(policy, error: &err) else {
      available = false
      stderr("passkey: Touch ID is not available (\(err?.localizedDescription ?? "unknown")).")
      return
    }
    ctx.evaluatePolicy(policy, localizedReason: reason) { [self] success, _ in
      lock.lock(); _ok = success; lock.unlock(); sem.signal()
    }
    #endif
  }

  // true once the sheet has been answered (or has failed)
  func waitDone(_ seconds: TimeInterval) -> Bool {
    lock.lock(); let d = _done; lock.unlock()
    if d { return true }
    guard available else { Thread.sleep(forTimeInterval: seconds); return false }
    if sem.wait(timeout: .now() + seconds) == .success { lock.lock(); _done = true; lock.unlock(); return true }
    return false
  }

  func invalidate() {
    #if !TESTING
    ctx.invalidate()
    #endif
  }
}

// The phone half: create the request, then poll every 1.5 s. Status: starting, pending, approved,
// denied, expired or failed (no network, no approver, or a server error).
final class PhoneRequest {
  private let lock = NSLock()
  private var _status = "starting", _note = ""
  var status: String { lock.lock(); defer { lock.unlock() }; return _status }
  var note: String { lock.lock(); defer { lock.unlock() }; return _note }
  private func set(_ s: String, _ n: String = "") { lock.lock(); _status = s; _note = n; lock.unlock() }

  func fail(_ n: String) { set("failed", n) }

  func start(_ cfg: TeamConfig, what: String, names: [String], sid: String, channel: String, deadline: Date) {
    Thread.detachNewThread { [self] in
      let body: [String: Any] = ["device": cfg.device, "session": sid, "what": what, "rules": names, "channel": channel]
      guard let r = teamHTTP("POST", "/api/team/approvals", bearer: cfg.key, body: body, timeout: 6) else { set("failed", "network"); return }
      if r.status == 409 { set("failed", "no_approver"); return }
      guard r.status == 200 || r.status == 201, let id = r.json?["id"] as? String,
            id.range(of: "^[A-Za-z0-9_-]{1,80}$", options: .regularExpression) != nil else { set("failed", "HTTP \(r.status)"); return }
      set("pending")
      while Date() < deadline {
        if let g = teamHTTP("GET", "/api/team/approvals/\(id)", bearer: cfg.key, timeout: 5) {
          if g.status == 200, let st = g.json?["status"] as? String {
            if st == "approved" || st == "denied" { set(st, g.json?["by"] as? String ?? ""); return }
            if st == "expired" { set("expired"); return }
          } else if g.status == 401 || g.status == 403 || g.status == 404 { set("failed", "HTTP \(g.status)"); return }
        }
        Thread.sleep(forTimeInterval: 1.5)
      }
    }
  }
}

// Outcomes: touchid, phone, two, phone-denied, no-second, denied. Finishes inside `timeout`.
// touchid_or_phone: the first approval wins; a phone answer dismisses the sheet; a phone denial denies;
// no network or approver means Touch ID alone. two_person: Touch ID and a phone approval, both
// required, and anything missing denies.
func teamApproval(reason: String, what: String, names: [String], sid: String, channel: String,
                  timeout: Double) -> (outcome: String, by: String?) {
  let deadline = Date().addingTimeInterval(max(timeout, 3))
  let two = channel == "two_person"
  let phone = PhoneRequest()
  if let cfg = loadTeamConfig() {
    phone.start(cfg, what: what, names: names, sid: sid, channel: channel, deadline: deadline)
  } else { phone.fail("not in a team") }
  let sheet = TouchSheet(reason: reason)
  var touchOK = false
  if two && !sheet.available { return ("denied", nil) }
  while Date() < deadline {
    let s = phone.status
    if s == "denied" { sheet.invalidate(); return ("phone-denied", phone.note) }
    if two {
      if s == "failed" || s == "expired" { sheet.invalidate(); return ("no-second", nil) }
      if touchOK && s == "approved" { return ("two", phone.note) }
    } else {
      if s == "approved" { sheet.invalidate(); return ("phone", phone.note) }
      if !sheet.available && s == "failed" { return ("denied", nil) }
    }
    if !touchOK && sheet.waitDone(0.1) {
      if !sheet.ok { return ("denied", nil) }
      if !two { return ("touchid", nil) }
      touchOK = true
    } else if touchOK { Thread.sleep(forTimeInterval: 0.1) }
  }
  sheet.invalidate()
  return (two && touchOK ? "no-second" : "denied", nil)
}

// MARK: Commands

func validKey(_ k: String, _ prefix: String) -> Bool {
  k.range(of: "^\(prefix)[A-Za-z0-9_-]{16,160}$", options: .regularExpression) != nil
}

func teamStatus() -> Int32 {
  guard let cfg = loadTeamConfig() else {
    print("team:     not in a team")
    if mdmEnrollToken() != nil { print("          a managed enrollment token is present: `passkey team sync` enrolls this Mac") }
    print("          \(teamPrivacy)")
    return 0
  }
  print("team:     \(teamStatusLine(cfg))")
  print("license:  \(licenseSummary(teamLicense()))")
  if let t = loadTeamPolicy() {
    let rules = t.channelRules.map { $0.joined(separator: ", ") } ?? "all rules"
    print("policy:   version \(t.version); mode \(t.mode ?? "local"); presets \(t.presets.isEmpty ? "none" : t.presets.joined(separator: ", ")); \(t.rules.count) extra rule(s)")
    print("approval: \(t.channel) for \(rules), \(Int(t.timeout)) s")
    print("audit:    shipping \(t.ship ? "on" : "off")")
  } else {
    print("policy:   none applied\(teamPolicyProblem.map { " (\(safe($0)))" } ?? "")")
    print("audit:    shipping on")
  }
  let pending = max(0, fileSize(auditLog) - (readNoFollow(teamDir + "/ship.offset").flatMap { String(data: $0, encoding: .utf8) }.flatMap { Int($0.trimmingCharacters(in: .whitespacesAndNewlines)) } ?? 0))
  print("          \(pending) byte(s) of audit log waiting to be sent")
  print("sync:     \(lastSyncStamp().map { "last attempt " + ISO8601DateFormatter().string(from: Date(timeIntervalSince1970: $0)) } ?? "never")")
  print("privacy:  \(teamPrivacy)")
  return 0
}

func teamLeave() -> Int32 {
  for f in ["team.json", "policy.json", "license.json", "ship.offset", "sync.stamp", "sync.lock"] { unlink(teamDir + "/" + f) }
  rmdir(teamDir)
  audit("TEAM-LEFT")
  print("passkey: left the team. The team license and policy are removed from this Mac.")
  if fm.fileExists(atPath: systemDir + "/team.json") { print("         \(systemDir)/team.json is root-owned: remove it with sudo.") }
  if mdmEnrollToken() != nil { print("         A managed enrollment token is still set, so the next sync enrolls this Mac again.") }
  return 0
}

func teamCommand(_ a: [String]) -> Int32 {
  switch a.first ?? "" {
  case "join":
    guard a.count == 2, validKey(a[1], "pkm_") else { stderr("usage: passkey team join <member key>"); return 1 }
    try? fm.createDirectory(atPath: teamDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    guard saveTeamConfig(key: a[1], memberId: nil) else { stderr("passkey: could not write \(teamDir)/team.json"); return 1 }
    audit("TEAM-JOINED")
    print("passkey: joined the team as \(safe(hostLabel()))")
    return teamSync(background: false)
  case "enroll":
    guard a.count == 2, validKey(a[1], "pke_") else { stderr("usage: passkey team enroll <enroll token>"); return 1 }
    try? fm.createDirectory(atPath: teamDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    if let err = teamEnroll(token: a[1]) { stderr("passkey: " + err); return 1 }
    print("passkey: enrolled in the team")
    return teamSync(background: false)
  case "sync": return teamSync(background: a.contains("--background"))
  case "status": return teamStatus()
  case "leave": return teamLeave()
  default:
    stderr("usage: passkey team join <member key> | enroll <enroll token> | sync | status | leave")
    return 1
  }
}

// MARK: - CLI

func status() -> Int32 {
  let p = currentPolicy()
  print("config:   \(configDir())/config.json\(configDir() == systemDir ? " (hardened, root-owned)" : "")")
  switch p.state {
  case "approved": print("approval: ok")
  case "hardened": print("approval: not needed (hardened)")
  default:
    print("approval: \(safe(p.state))")
    print("          Until you run `passkey approve` in your terminal, passkey enforces the last approved")
    print("          rules (or the built-in Stripe rules) plus the current files, in per-call mode.")
  }
  print("auth:     Touch ID only (no password fallback)")
  print("mode:     \(p.mode)\(p.mode == "window" ? " (\(Int(p.windowMinutes)) min)" : "")")
  print("presets:  \(p.presets.isEmpty ? "none" : p.presets.joined(separator: ", ")) (plus the built-in guard)")
  if let t = loadTeamConfig() {
    print("team:     \(teamStatusLine(t)); approval \(p.team?.channel ?? "touchid") (run `passkey team status` for more)")
    print("license:  \(licenseSummary(teamLicense()))")
    if let line = teamPolicyProblem { print("          team policy not applied: \(safe(line))") }
  }
  print("rules:    \(p.rules.filter { $0.action == "block" }.count) block, \(p.rules.filter { $0.action == "auth" }.count) ask")
  let windows = (try? fm.contentsOfDirectory(atPath: stateDir).filter { $0.hasSuffix(".token") }) ?? []
  print("windows:  \(windows.count) token file(s) on disk (run `passkey lock` to close all)")
  return 0
}

func lock() -> Int32 {
  for f in (try? fm.contentsOfDirectory(atPath: stateDir)) ?? [] where f.hasSuffix(".token") {
    try? fm.removeItem(atPath: stateDir + "/" + f)
  }
  print("passkey: all approval windows closed")
  return 0
}

// passkey license: kept so old instructions still work. Nothing on a single Mac needs a license,
// and a Pro license file left over from an earlier version is simply not read.
func licenseCommand() -> Int32 {
  print("passkey: free and open source. No license is needed, and a Pro license file can be deleted.")
  print("         The paid Team service delivers its own license with `passkey team sync`.")
  return 0
}

let args = CommandLine.arguments.dropFirst()
let usage = "usage: passkey [hook|status|lock|license|team join|enroll|sync|status|leave|check-config|approve|test-dialog|install-hook <path>|uninstall-hook|builtin stripe|guard]"
let code: Int32
// --help prints usage and does nothing else, so asking for help never approves or installs anything
if args.contains("--help") || args.contains("-h") { print(usage); exit(0) }
switch args.first ?? "hook" {
case "hook": code = runHook()
case "status": code = status()
case "lock": code = lock()
case "license": code = licenseCommand()
case "team": code = teamCommand(Array(args.dropFirst()))
case "check-config":
  do { let c = try loadConfig(); print("ok: \(c.rules.count) rules from \(c.presets.count) presets + config"); code = 0 }
  catch { stderr("config error: \(error)"); code = 1 }
case "test-dialog":
  code = authenticate("passkey test: confirm Touch ID works.") ? 0 : 1
  print(code == 0 ? "Touch ID confirmed" : "Touch ID not confirmed")
case "approve", "seal":
  do {
    let cfg = try loadConfig()
    if approve(cfg) { print("passkey: config approved"); code = 0 }
    else { stderr("passkey: not approved (Touch ID not confirmed)"); code = 1 }
  } catch { stderr("config error: \(error)"); code = 1 }
case "install-hook":
  // Touch ID first, so an agent cannot quietly re-point or re-register the hook
  do {
    let cfg = try loadConfig()
    let binary = args.dropFirst().first ?? CommandLine.arguments[0]
    let reason = "register \(safe(binary)) as the Claude Code hook in \(safe(settingsPath())) and approve the passkey config:"
    guard approve(cfg, reason: reason) else { stderr("passkey: Touch ID not confirmed, nothing changed"); exit(1) }
    try installHook(binary); code = 0
  } catch { stderr("\(error)"); code = 1 }
case "uninstall-hook":
  guard authenticate("remove passkey from Claude Code. Payments and other gated actions will stop asking for Touch ID.") else {
    stderr("passkey: Touch ID not confirmed, passkey left in place"); exit(1)
  }
  do { try uninstallHook(); code = 0 } catch { stderr("\(error)"); code = 1 }
case "builtin":
  switch args.dropFirst().first ?? "" {
  case "stripe": print(stripeJSON); code = 0
  case "guard": print(guardJSON); code = 0
  default: stderr("usage: passkey builtin stripe|guard"); code = 1
  }
default:
  print(usage)
  code = 1
}
exit(code)

