import Foundation

/// AI Coach provider backed by the user's ChatGPT plan ("Sign in with ChatGPT", see ChatGPTAuth).
///
/// Uses the public Responses API with the signed-in account's OAuth token. Per OpenAI's plan-usage
/// rules every request is `store: false` + `stream: true`, sends no temperature / max_output_tokens /
/// user fields, and only counts as complete after `response.completed`. The `key` argument the coach
/// passes is ignored: a fresh (auto-refreshed) access token is fetched for each request instead.
struct ChatGPTClient: AIProviderClient {

    static let responsesURL = URL(string: "https://api.openai.com/v1/responses")!
    static let modelsURL = URL(string: "https://api.openai.com/v1/models")!

    func send(
        key: String,
        model: String,
        systemPrompt: String,
        messages: [(role: ChatMessage.Role, content: String)],
        session: URLSession
    ) async throws -> String {
        var text = ""
        try await stream(key: key, model: model, systemPrompt: systemPrompt, messages: messages,
                         session: session) { text += $0 }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw AICoachError.emptyReply("ChatGPT returned an empty reply. Try again.") }
        return trimmed
    }

    func stream(
        key: String,
        model: String,
        systemPrompt: String,
        messages: [(role: ChatMessage.Role, content: String)],
        session: URLSession,
        onDelta: (String) -> Void
    ) async throws {
        let token = try await Self.token()
        guard !model.trimmingCharacters(in: .whitespaces).isEmpty else {
            throw AICoachError.emptyReply("Pick a ChatGPT model first (tap Refresh models).")
        }
        let body: [String: Any] = [
            "model": model,
            "instructions": systemPrompt,
            "input": messages.map { ["role": $0.role.rawValue, "content": $0.content] },
            "store": false,
            "stream": true,
        ]
        var req = URLRequest(url: Self.responsesURL)
        req.httpMethod = "POST"
        req.timeoutInterval = 180
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("text/event-stream", forHTTPHeaderField: "Accept")
        req.httpBody = try JSONSerialization.data(withJSONObject: body)

        let bytes: URLSession.AsyncBytes
        let response: URLResponse
        do { (bytes, response) = try await session.bytes(for: req) }
        catch { throw AICoachError.network(error.localizedDescription) }
        guard let http = response as? HTTPURLResponse else { throw AICoachError.network("no HTTP response") }

        guard (200...299).contains(http.statusCode) else {
            var raw = ""
            for try await line in bytes.lines { raw += line; if raw.count > 64_000 { break } }
            throw Self.mapError(status: http.statusCode, body: Data(raw.utf8))
        }

        var completed = false
        var dataLines: [String] = []
        func dispatch() throws {
            defer { dataLines.removeAll() }
            guard !dataLines.isEmpty else { return }
            let payload = dataLines.joined(separator: "\n")
            guard payload != "[DONE]",
                  let event = (try? JSONSerialization.jsonObject(with: Data(payload.utf8))) as? [String: Any],
                  let type = event["type"] as? String else { return }
            switch type {
            case "response.output_text.delta":
                if let delta = event["delta"] as? String { onDelta(delta) }
            case "response.completed":
                completed = true
            case "response.failed", "error":
                let detail = (event["response"] as? [String: Any]) ?? event
                throw Self.mapError(status: http.statusCode, json: detail)
            case "response.incomplete":
                throw AICoachError.emptyReply("ChatGPT stopped before finishing the reply. Try again.")
            default:
                break
            }
        }
        for try await line in bytes.lines {
            if line.isEmpty { try dispatch(); if completed { break }; continue }
            if line.hasPrefix("data:") {
                dataLines.append(String(line.dropFirst(5)).trimmingCharacters(in: .whitespaces))
            } else if line.hasPrefix("event:"), !dataLines.isEmpty {
                // A new event began without a blank separator; flush the previous one.
                try dispatch()
                if completed { break }
            }
        }
        if !completed { try dispatch() }
        guard completed else {
            throw AICoachError.emptyReply("The ChatGPT connection was interrupted before the reply finished. Try again.")
        }
    }

    /// The ChatGPT model catalogue for this account (`models[].slug` where visibility == "list").
    func fetchModels(key: String, session: URLSession) async throws -> [String] {
        let token = try await Self.token()
        var req = URLRequest(url: Self.modelsURL)
        req.httpMethod = "GET"
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        let (data, response): (Data, URLResponse)
        do { (data, response) = try await session.data(for: req) }
        catch { throw AICoachError.network(error.localizedDescription) }
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard (200...299).contains(status) else { throw Self.mapError(status: status, body: data) }
        guard let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { throw AICoachError.decode }
        return Self.parseModels(json)
    }

    /// Pure: accepts the ChatGPT catalogue shape (`models[{slug, visibility}]`) and, defensively, the
    /// Platform shape (`data[{id}]`).
    static func parseModels(_ json: [String: Any]) -> [String] {
        if let models = json["models"] as? [[String: Any]] {
            return models.compactMap { m in
                guard let slug = m["slug"] as? String, !slug.isEmpty else { return nil }
                if let vis = m["visibility"] as? String, vis != "list" { return nil }
                return slug
            }
        }
        if let data = json["data"] as? [[String: Any]] {
            return data.compactMap { $0["id"] as? String }.filter { !$0.isEmpty }
        }
        return []
    }

    // MARK: Helpers

    private static func token() async throws -> String {
        do { return try await ChatGPTAuth.shared.validAccessToken() }
        catch let e as ChatGPTAuthError { throw AICoachError.emptyReply(e.errorDescription ?? "Sign in with ChatGPT again.") }
    }

    private static func mapError(status: Int, body: Data) -> AICoachError {
        let json = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any] ?? [:]
        return mapError(status: status, json: json)
    }

    /// Plan-usage specific errors get plain-language messages; everything else falls back to the
    /// coach's normal wording. Sign-in problems are never reported as "API key rejected".
    static func mapError(status: Int, json: [String: Any]) -> AICoachError {
        let err = (json["error"] as? [String: Any]) ?? json
        let code = (err["code"] as? String) ?? (json["error"] as? String) ?? ""
        let message = (err["message"] as? String) ?? ""
        switch code {
        case "subscription_sharing_usage_limit_exceeded":
            return .rateLimited("You've reached the ChatGPT usage limit you set for NOOP, or your plan's limit. It resets later; you can raise the NOOP limit in ChatGPT settings.")
        case "subscription_sharing_usage_unavailable":
            return .emptyReply("ChatGPT plan usage isn't available for this account right now. Check that your plan includes using ChatGPT in other apps.")
        default:
            break
        }
        if status == 401 || status == 403 {
            return .emptyReply("ChatGPT refused the request (\(status))\(message.isEmpty ? "" : ": \(message)"). If this keeps happening, disconnect and sign in with ChatGPT again.")
        }
        if status == 429 { return .rateLimited(message) }
        if status >= 400 { return .server(status, message.isEmpty ? code : message) }
        return .emptyReply(message.isEmpty ? "ChatGPT reported an error (\(code.isEmpty ? "unknown" : code))." : "ChatGPT reported an error: \(message)")
    }
}
