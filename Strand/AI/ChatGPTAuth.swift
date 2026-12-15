import Foundation
import Network
import AuthenticationServices
import CryptoKit
import Security
#if os(iOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif

// MARK: - Sign in with ChatGPT (official OpenAI OAuth, plan usage)
//
// OpenAI's "Sign in with ChatGPT" lets open-source and personal apps run model calls on the signed-in
// user's ChatGPT plan instead of an API key. This follows OpenAI's published flow for open-source /
// locally run clients (developers.openai.com/siwc, sign-in-with-chatgpt-devkit):
//
//   * public client + PKCE (S256), fresh state / nonce / verifier per attempt;
//   * first sign-in uses `client_id=dynamic_agent_client` + `agent_name_hint`, and OpenAI registers the
//     app during the flow, returning the issued client id on the callback (saved and reused after);
//   * loopback redirect `http://127.0.0.1:<port>/auth/callback` served by a tiny in-app listener while
//     the system sign-in sheet (ASWebAuthenticationSession) is open — no password ever reaches NOOP;
//   * scopes `openid profile email offline_access resource.invoke chatgpt.tokens.use.direct`,
//     resource `https://api.openai.com/v1`; plan usage requires `chatgpt.tokens.use.direct` granted;
//   * inference goes to the public Responses API (see ChatGPTClient), never ChatGPT backend endpoints.
//
// Tokens live in the Keychain. Nothing here runs until the user taps "Continue with ChatGPT".

enum ChatGPTAuthError: LocalizedError {
    case cancelled
    case couldNotStart
    case discoveryFailed
    case callbackFailed(String)
    case registrationIncomplete
    case provider(String)
    case invalidResponse(String)
    case sharingNotEnabled
    case signInRequired

    var errorDescription: String? {
        switch self {
        case .cancelled: return "ChatGPT sign-in was cancelled."
        case .couldNotStart: return "The ChatGPT sign-in page could not be opened. Try again."
        case .discoveryFailed: return "ChatGPT sign-in is unavailable right now (could not verify OpenAI's sign-in configuration). Try again shortly."
        case .callbackFailed(let d): return "ChatGPT sign-in could not finish: \(d). Try again."
        case .registrationIncomplete: return "ChatGPT did not finish registering NOOP. Please sign in again."
        case .provider(let d): return "ChatGPT sign-in failed: \(d)."
        case .invalidResponse(let d): return "ChatGPT returned an unexpected sign-in response (\(d)). Please sign in again."
        case .sharingNotEnabled: return "You're signed in, but ChatGPT plan usage wasn't granted to NOOP. Your plan may not include it, or token sharing is turned off in your ChatGPT settings."
        case .signInRequired: return "Your ChatGPT sign-in has expired. Disconnect and sign in with ChatGPT again."
        }
    }
}

@MainActor
final class ChatGPTAuth: NSObject, ObservableObject, ASWebAuthenticationPresentationContextProviding {
    static let shared = ChatGPTAuth()

    nonisolated static let issuer = "https://auth.openai.com"
    nonisolated static let resource = "https://api.openai.com/v1"
    static let scopes = "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"
    static let sharingScope = "chatgpt.tokens.use.direct"
    private static let callbackPath = "/auth/callback"
    private static let appName = "NOOP"
    /// The issued (registered) client id survives sign-out so a later sign-in reuses the registration.
    private static let clientIdKey = "ai.chatgpt.clientId"

    struct Connection: Codable {
        var clientId: String
        var accessToken: String
        var refreshToken: String?
        var expiresAt: Date
        var earliestRefreshAt: Date?
        var scopes: [String]
        var subject: String
        var email: String?
        var name: String?
    }

    @Published private(set) var connection: Connection?
    @Published private(set) var signingIn = false

    var isSignedIn: Bool { connection != nil }
    var accountLabel: String? { connection?.email ?? connection?.name }

    private var webSession: ASWebAuthenticationSession?
    /// Window the sign-in sheet attaches to; set on the main actor before the sheet starts, read by the
    /// (nonisolated) AuthenticationServices callback.
    private final class AnchorBox: @unchecked Sendable { var anchor: ASPresentationAnchor? }
    private nonisolated let anchorBox = AnchorBox()
    private var refreshTask: Task<Connection, Error>?
    private let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 60
        return URLSession(configuration: config)
    }()

    private override init() {
        super.init()
        connection = ChatGPTTokenStore.load()
    }

    // MARK: Public API

    /// Interactive sign-in. Opens OpenAI's own sign-in page in the system browser sheet.
    func signIn() async throws {
        guard !signingIn else { return }
        signingIn = true
        defer { signingIn = false; webSession = nil }

        let discovery = try await Self.discover(session: session)
        let state = Self.randomValue(), nonce = Self.randomValue(), verifier = Self.randomValue()
        let challenge = Self.base64url(Data(SHA256.hash(data: Data(verifier.utf8))))
        let savedClientId = UserDefaults.standard.string(forKey: Self.clientIdKey)

        let server = try LoopbackCallbackServer(expectedState: state, path: Self.callbackPath)
        defer { server.stop() }
        let port = try await server.start()
        let redirectURI = "http://127.0.0.1:\(port)\(Self.callbackPath)"

        guard var comps = URLComponents(string: discovery.authorizationEndpoint) else { throw ChatGPTAuthError.discoveryFailed }
        var items = [
            URLQueryItem(name: "client_id", value: savedClientId ?? "dynamic_agent_client"),
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "redirect_uri", value: redirectURI),
            URLQueryItem(name: "scope", value: Self.scopes),
            URLQueryItem(name: "resource", value: Self.resource),
            URLQueryItem(name: "state", value: state),
            URLQueryItem(name: "nonce", value: nonce),
            URLQueryItem(name: "code_challenge_method", value: "S256"),
            URLQueryItem(name: "code_challenge", value: challenge),
        ]
        if savedClientId == nil { items.append(URLQueryItem(name: "agent_name_hint", value: Self.appName)) }
        if let email = connection?.email { items.append(URLQueryItem(name: "login_hint", value: email)) }
        comps.queryItems = items
        // `+` and other reserved characters in the scope list must be percent-encoded for a strict server.
        comps.percentEncodedQuery = comps.percentEncodedQuery?.replacingOccurrences(of: "+", with: "%2B")
        guard let authURL = comps.url else { throw ChatGPTAuthError.discoveryFailed }

        let query: [String: String] = try await withCheckedThrowingContinuation { cont in
            var resumed = false
            let finish: (Result<[String: String], Error>) -> Void = { result in
                guard !resumed else { return }
                resumed = true
                cont.resume(with: result)
            }
            // callbackURLScheme nil: the sheet never completes on its own; the loopback listener
            // receives the redirect and we dismiss the sheet. The completion then only reports a
            // user cancel (or our own dismissal, which `resumed` ignores).
            let web = ASWebAuthenticationSession(url: authURL, callbackURLScheme: nil) { _, _ in
                DispatchQueue.main.async { finish(.failure(ChatGPTAuthError.cancelled)) }
            }
            server.onResult = { [weak web] result in
                DispatchQueue.main.async {
                    finish(result)
                    web?.cancel()
                }
            }
            anchorBox.anchor = Self.currentWindow()
            web.presentationContextProvider = self
            web.prefersEphemeralWebBrowserSession = false   // reuse an existing chatgpt.com login
            webSession = web
            if !web.start() { finish(.failure(ChatGPTAuthError.couldNotStart)) }
        }

        if let error = query["error"] {
            throw ChatGPTAuthError.provider(query["error_description"] ?? error)
        }
        guard let code = query["code"], !code.isEmpty else { throw ChatGPTAuthError.registrationIncomplete }
        let returnedClientId = query["client_id"]
        guard let clientId = returnedClientId ?? savedClientId,
              clientId != "dynamic_agent_client",
              clientId.range(of: "^[A-Za-z0-9_-]{1,200}$", options: .regularExpression) != nil,
              savedClientId == nil || returnedClientId == nil || savedClientId == returnedClientId else {
            throw ChatGPTAuthError.registrationIncomplete
        }
        // Keep the registration even if the one-time code exchange below fails.
        UserDefaults.standard.set(clientId, forKey: Self.clientIdKey)

        let data = try await tokenRequest(discovery.tokenEndpoint, [
            "grant_type": "authorization_code",
            "client_id": clientId,
            "code": code,
            "code_verifier": verifier,
            "redirect_uri": redirectURI,
            "resource": Self.resource,
        ])
        guard let idToken = data["id_token"] as? String else { throw ChatGPTAuthError.invalidResponse("no identity") }
        let identity = try Self.checkIdentity(idToken, issuer: discovery.issuer, clientId: clientId, nonce: nonce)
        let conn = try Self.makeConnection(from: data, clientId: clientId, previous: nil, identity: identity)
        guard conn.scopes.contains(Self.sharingScope) else {
            ChatGPTTokenStore.save(conn)   // signed in; the coach explains why it can't send
            connection = conn
            throw ChatGPTAuthError.sharingNotEnabled
        }
        ChatGPTTokenStore.save(conn)
        connection = conn
    }

    /// A non-expired access token, refreshing (once, serialized) when it is within a minute of expiry.
    func validAccessToken() async throws -> String {
        guard let conn = connection else { throw ChatGPTAuthError.signInRequired }
        guard conn.scopes.contains(Self.sharingScope) else { throw ChatGPTAuthError.sharingNotEnabled }
        if conn.expiresAt > Date().addingTimeInterval(60) { return conn.accessToken }
        if let earliest = conn.earliestRefreshAt, earliest > Date() {
            if conn.expiresAt > Date() { return conn.accessToken }
            throw ChatGPTAuthError.provider("your ChatGPT connection can't refresh yet; try again shortly")
        }
        if let running = refreshTask { return try await running.value.accessToken }
        let task = Task { () throws -> Connection in try await self.refresh(conn) }
        refreshTask = task
        defer { refreshTask = nil }
        do {
            let refreshed = try await task.value
            ChatGPTTokenStore.save(refreshed)
            connection = refreshed
            return refreshed.accessToken
        } catch let e as ChatGPTAuthError {
            if case .provider = e {} else { forgetLocally() }
            throw e
        }
    }

    /// Sign out: revoke the refresh token (best effort) and forget the tokens locally.
    func signOut() {
        let conn = connection
        forgetLocally()
        guard let conn, let refresh = conn.refreshToken else { return }
        Task.detached { [session] in
            guard let discovery = try? await ChatGPTAuth.discover(session: session),
                  let endpoint = discovery.revocationEndpoint, let url = URL(string: endpoint) else { return }
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
            req.httpBody = ChatGPTAuth.form(["token": refresh, "token_type_hint": "refresh_token", "client_id": conn.clientId])
            _ = try? await session.data(for: req)
        }
    }

    private func forgetLocally() {
        ChatGPTTokenStore.clear()
        connection = nil
    }

    // MARK: Refresh

    private func refresh(_ conn: Connection) async throws -> Connection {
        guard let refreshToken = conn.refreshToken else { throw ChatGPTAuthError.signInRequired }
        let discovery = try await Self.discover(session: session)
        let data: [String: Any]
        do {
            data = try await tokenRequest(discovery.tokenEndpoint, [
                "grant_type": "refresh_token",
                "client_id": conn.clientId,
                "refresh_token": refreshToken,
                "resource": Self.resource,
            ])
        } catch ChatGPTAuthError.provider(let detail) where detail.contains("invalid_grant") {
            throw ChatGPTAuthError.signInRequired
        }
        var identity = Identity(subject: conn.subject, email: conn.email, name: conn.name)
        if let idToken = data["id_token"] as? String {
            identity = try Self.checkIdentity(idToken, issuer: discovery.issuer, clientId: conn.clientId, nonce: nil)
            guard identity.subject == conn.subject else { throw ChatGPTAuthError.signInRequired }
        }
        return try Self.makeConnection(from: data, clientId: conn.clientId, previous: conn, identity: identity)
    }

    // MARK: HTTP

    private func tokenRequest(_ endpoint: String, _ fields: [String: String]) async throws -> [String: Any] {
        guard let url = URL(string: endpoint) else { throw ChatGPTAuthError.discoveryFailed }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        req.httpBody = Self.form(fields)
        let (data, resp): (Data, URLResponse)
        do { (data, resp) = try await session.data(for: req) }
        catch { throw ChatGPTAuthError.provider("network problem: \(error.localizedDescription)") }
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        guard (200..<300).contains(status), let json else {
            let code = (json?["error"] as? String) ?? "HTTP \(status)"
            let desc = json?["error_description"] as? String
            throw ChatGPTAuthError.provider(desc.map { "\(code): \($0)" } ?? code)
        }
        return json
    }

    struct Discovery {
        let issuer: String
        let authorizationEndpoint: String
        let tokenEndpoint: String
        let revocationEndpoint: String?
    }

    nonisolated static func discover(session: URLSession) async throws -> Discovery {
        guard let url = URL(string: "\(issuer)/.well-known/openid-configuration") else { throw ChatGPTAuthError.discoveryFailed }
        guard let fetched = try? await session.data(from: url),
              (fetched.1 as? HTTPURLResponse)?.statusCode == 200,
              let json = (try? JSONSerialization.jsonObject(with: fetched.0)) as? [String: Any],
              json["issuer"] as? String == issuer,
              let auth = json["authorization_endpoint"] as? String, auth.hasPrefix(issuer + "/"),
              let token = json["token_endpoint"] as? String, token.hasPrefix(issuer + "/") else {
            throw ChatGPTAuthError.discoveryFailed
        }
        var revoke = json["revocation_endpoint"] as? String
        if let r = revoke, !r.hasPrefix(issuer + "/") { revoke = nil }
        return Discovery(issuer: issuer, authorizationEndpoint: auth, tokenEndpoint: token, revocationEndpoint: revoke)
    }

    // MARK: Token parsing

    struct Identity { let subject: String; let email: String?; let name: String? }

    /// Claims check of the ID token returned directly by OpenAI's token endpoint over TLS:
    /// issuer, audience, nonce, expiry and subject.
    private static func checkIdentity(_ idToken: String, issuer: String, clientId: String, nonce: String?) throws -> Identity {
        let parts = idToken.split(separator: ".")
        guard parts.count == 3, let payload = base64urlDecode(String(parts[1])),
              let claims = (try? JSONSerialization.jsonObject(with: payload)) as? [String: Any] else {
            throw ChatGPTAuthError.invalidResponse("unreadable identity")
        }
        let audOK: Bool
        if let aud = claims["aud"] as? String { audOK = aud == clientId }
        else if let aud = claims["aud"] as? [String] { audOK = aud.contains(clientId) }
        else { audOK = false }
        let exp = (claims["exp"] as? NSNumber)?.doubleValue ?? 0
        guard claims["iss"] as? String == issuer, audOK,
              exp > Date().timeIntervalSince1970 - 300,
              let sub = claims["sub"] as? String, !sub.isEmpty else {
            throw ChatGPTAuthError.invalidResponse("identity did not match")
        }
        if let nonce, claims["nonce"] as? String != nonce { throw ChatGPTAuthError.invalidResponse("nonce mismatch") }
        if let azp = claims["azp"] as? String, azp != clientId { throw ChatGPTAuthError.invalidResponse("wrong client") }
        return Identity(subject: sub, email: claims["email"] as? String, name: claims["name"] as? String)
    }

    private static func makeConnection(from data: [String: Any], clientId: String, previous: Connection?, identity: Identity) throws -> Connection {
        let scopeString = (data["scope"] as? String) ?? previous?.scopes.joined(separator: " ")
        guard let scopeString else { throw ChatGPTAuthError.invalidResponse("no granted permissions") }
        let scopes = scopeString.split(whereSeparator: { $0 == " " }).map(String.init)
        guard let access = data["access_token"] as? String, !access.isEmpty,
              (data["token_type"] as? String)?.lowercased() == "bearer",
              let expiresIn = (data["expires_in"] as? NSNumber)?.doubleValue, expiresIn > 0 else {
            throw ChatGPTAuthError.invalidResponse("incomplete credentials")
        }
        let refresh = (data["refresh_token"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? previous?.refreshToken
        if scopes.contains("offline_access") && refresh == nil { throw ChatGPTAuthError.invalidResponse("no refresh token") }
        var earliest: Date?
        if let n = data["earliest_refresh_at"] as? NSNumber { earliest = Date(timeIntervalSince1970: n.doubleValue) }
        else if let s = data["earliest_refresh_at"] as? String { earliest = ISO8601DateFormatter().date(from: s) }
        return Connection(clientId: clientId, accessToken: access, refreshToken: refresh,
                          expiresAt: Date().addingTimeInterval(expiresIn), earliestRefreshAt: earliest,
                          scopes: scopes, subject: identity.subject, email: identity.email, name: identity.name)
    }

    // MARK: Helpers

    nonisolated static func form(_ fields: [String: String]) -> Data {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        return Data(fields.map { key, value in
            "\(key)=\(value.addingPercentEncoding(withAllowedCharacters: allowed) ?? value)"
        }.joined(separator: "&").utf8)
    }

    private static func randomValue() -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        return base64url(Data(bytes))
    }

    static func base64url(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func base64urlDecode(_ s: String) -> Data? {
        var b = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b.count % 4 != 0 { b += "=" }
        return Data(base64Encoded: b)
    }

    nonisolated func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        anchorBox.anchor!
    }

    private static func currentWindow() -> ASPresentationAnchor {
        #if os(iOS)
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        let scene = scenes.first { $0.activationState == .foregroundActive } ?? scenes.first
        if let window = scene?.windows.first(where: { $0.isKeyWindow }) ?? scene?.windows.first { return window }
        return scene.map { UIWindow(windowScene: $0) } ?? UIWindow()
        #elseif os(macOS)
        return NSApplication.shared.keyWindow ?? NSApplication.shared.windows.first ?? NSWindow()
        #else
        return ASPresentationAnchor()
        #endif
    }
}

// MARK: - Keychain storage

enum ChatGPTTokenStore {
    private static let service = "com.noop.chatgpt"
    private static let account = "connection"
    private static var query: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account]
    }

    static func load() -> ChatGPTAuth.Connection? {
        var q = query
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let data = out as? Data else { return nil }
        return try? JSONDecoder().decode(ChatGPTAuth.Connection.self, from: data)
    }

    @discardableResult
    static func save(_ conn: ChatGPTAuth.Connection) -> Bool {
        guard let data = try? JSONEncoder().encode(conn) else { return false }
        SecItemDelete(query as CFDictionary)
        var add = query
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return SecItemAdd(add as CFDictionary, nil) == errSecSuccess
    }

    static func clear() { SecItemDelete(query as CFDictionary) }
}

// MARK: - Loopback callback listener

/// Minimal HTTP listener bound to 127.0.0.1 that accepts exactly one valid OAuth redirect
/// (`GET <path>?state=…`). Requests with the wrong path/host/state get an error page and do not
/// consume the pending sign-in.
final class LoopbackCallbackServer {
    var onResult: ((Result<[String: String], Error>) -> Void)?

    private let listener: NWListener
    private let queue = DispatchQueue(label: "noop.chatgpt.callback")
    private let expectedState: String
    private let path: String
    private var port: UInt16 = 0
    private var done = false

    init(expectedState: String, path: String) throws {
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: .any)
        params.acceptLocalOnly = true
        params.allowLocalEndpointReuse = true
        do { listener = try NWListener(using: params) }
        catch { throw ChatGPTAuthError.callbackFailed("could not open the local sign-in listener") }
        self.expectedState = expectedState
        self.path = path
    }

    func start() async throws -> UInt16 {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<UInt16, Error>) in
            var resumed = false
            listener.stateUpdateHandler = { [weak self] state in
                guard let self else { return }
                switch state {
                case .ready:
                    guard !resumed, let p = self.listener.port?.rawValue, p != 0 else { return }
                    resumed = true
                    self.port = p
                    cont.resume(returning: p)
                case .failed(let error):
                    if !resumed { resumed = true; cont.resume(throwing: ChatGPTAuthError.callbackFailed(error.localizedDescription)) }
                    else { self.deliver(.failure(ChatGPTAuthError.callbackFailed("the local sign-in listener stopped"))) }
                case .cancelled:
                    if !resumed { resumed = true; cont.resume(throwing: ChatGPTAuthError.cancelled) }
                default: break
                }
            }
            listener.newConnectionHandler = { [weak self] conn in self?.handle(conn) }
            listener.start(queue: queue)
        }
    }

    func stop() {
        listener.cancel()
    }

    private func deliver(_ result: Result<[String: String], Error>) {
        guard !done else { return }
        done = true
        onResult?(result)
    }

    private func handle(_ conn: NWConnection) {
        conn.start(queue: queue)
        receive(conn, buffer: Data())
    }

    private func receive(_ conn: NWConnection, buffer: Data) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 16_384) { [weak self] data, _, isComplete, error in
            guard let self else { conn.cancel(); return }
            var buf = buffer
            if let data { buf.append(data) }
            if let headerEnd = buf.range(of: Data("\r\n\r\n".utf8)) {
                self.respond(conn, head: String(decoding: buf[..<headerEnd.lowerBound], as: UTF8.self))
            } else if error != nil || isComplete || buf.count > 32_768 {
                conn.cancel()
            } else {
                self.receive(conn, buffer: buf)
            }
        }
    }

    private func respond(_ conn: NWConnection, head: String) {
        let lines = head.components(separatedBy: "\r\n")
        let request = lines.first?.split(separator: " ").map(String.init) ?? []
        let host = lines.dropFirst().first { $0.lowercased().hasPrefix("host:") }?
            .dropFirst(5).trimmingCharacters(in: .whitespaces)
        guard request.count >= 2, request[0] == "GET", !done,
              host == "127.0.0.1:\(port)",
              let comps = URLComponents(string: "http://127.0.0.1:\(port)\(request[1])"),
              comps.path == path else {
            send(conn, status: "404 Not Found", body: "Not found")
            return
        }
        let items = comps.queryItems ?? []
        let states = items.filter { $0.name == "state" }
        guard states.count == 1, let state = states[0].value,
              Data(state.utf8).count == Data(expectedState.utf8).count, state == expectedState else {
            send(conn, status: "400 Bad Request", body: "Invalid sign-in state. Return to NOOP and start again.")
            return
        }
        for name in ["code", "client_id", "error"] where items.filter({ $0.name == name }).count > 1 {
            send(conn, status: "400 Bad Request", body: "Invalid sign-in response.")
            deliver(.failure(ChatGPTAuthError.registrationIncomplete))
            return
        }
        var query: [String: String] = [:]
        for item in items { if let v = item.value { query[item.name] = v } }
        let html = """
        <!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">\
        <title>Return to NOOP</title><style>body{font:17px -apple-system,system-ui;max-width:32rem;margin:18vh auto;padding:24px}</style>\
        <h1>Return to NOOP</h1><p>NOOP is finishing your ChatGPT connection. You can close this page.</p></html>
        """
        send(conn, status: "200 OK", body: html, html: true)
        deliver(.success(query))
    }

    private func send(_ conn: NWConnection, status: String, body: String, html: Bool = false) {
        let bodyData = Data(body.utf8)
        let header = "HTTP/1.1 \(status)\r\nContent-Type: \(html ? "text/html" : "text/plain"); charset=utf-8\r\n"
            + "Content-Length: \(bodyData.count)\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n"
        conn.send(content: Data(header.utf8) + bodyData, completion: .contentProcessed { _ in conn.cancel() })
    }
}
