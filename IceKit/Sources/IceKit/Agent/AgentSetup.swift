import Foundation

/// How an agent gets to know ice-cli. The person hands it over: Ice doesn't write into another program's settings.
public enum AgentSetup: String, CaseIterable, Sendable {
    case claudeCode, codex, others

    public var name: String {
        switch self {
        case .claudeCode: "Claude Code"
        case .codex: "Codex"
        case .others: "Other agents (JSON)"
        }
    }

    /// Where the copied text belongs.
    public var place: String {
        switch self {
        case .claudeCode, .codex: "Copied. Paste it in Terminal."
        case .others: "Copied. Paste it in the settings of your agent."
        }
    }

    public func text(for tool: String) -> String {
        let word = tool.contains { !($0.isLetter || $0.isNumber || "/._-".contains($0)) } ? "'\(tool.replacing("'", with: "'\\''"))'" : tool
        return switch self {
        // For every project, not only the folder it is typed in.
        case .claudeCode: "claude mcp add --scope user ice -- \(word) mcp"
        case .codex: "codex mcp add ice -- \(word) mcp"
        case .others: (["mcpServers": ["ice": ["command": .text(tool), "args": ["mcp"]]]] as JSON).page
        }
    }
}
