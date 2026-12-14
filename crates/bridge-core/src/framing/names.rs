//! Stable sender names shared with the agent-mcp stack.

pub(super) use agent_mcp_names::name as sender_name;

#[cfg(test)]
mod tests {
    //! Historical Bridge name vectors.

    use super::sender_name;

    /// Canonical fixture addresses produce reproducible distinct names.
    #[test]
    fn names_are_deterministic() {
        assert_eq!(sender_name("example/claude/default/session"), "Shaded Snow");
        assert_eq!(
            sender_name("example/codex/default/session"),
            "Elastic Glade"
        );
    }
}
