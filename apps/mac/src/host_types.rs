//! Shared zero-dependency host callback, layout bounds, terminal naming, and
//! standalone HTML sandbox policy primitives.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use gpui::{Bounds, Pixels, Point};
use serde_json::Value;
use vibevalley_workspace::{Axis, Layout, Node};

/// Answers one `host.*` call of a hosted view (event `reply:<id>`).
#[derive(Clone)]
pub struct Replier {
    channel: nsh_engine::HostChannel,
    id: String,
}

impl std::fmt::Debug for Replier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Replier({})", self.id)
    }
}

impl Replier {
    pub fn new(channel: nsh_engine::HostChannel, id: String) -> Self {
        Self { channel, id }
    }

    pub fn send(self, envelope: vibevalley_server::gateway::bridge::Envelope) {
        let _ = self
            .channel
            .send(format!("reply:{}", self.id), serde_json::to_value(envelope).unwrap_or(Value::Null));
    }
}

/// Where each split was laid out last frame, for divider drags.
#[derive(Default, Clone)]
pub struct SplitBounds(Rc<RefCell<HashMap<u64, Bounds<Pixels>>>>);

impl SplitBounds {
    pub(crate) fn insert(&self, id: u64, bounds: Bounds<Pixels>) {
        self.0.borrow_mut().insert(id, bounds);
    }

    /// The fraction child `index` of `split` should take of the space it
    /// shares with the next child, for a divider dragged to `at`.
    pub fn fraction(&self, layout: &Layout, split: u64, index: usize, at: Point<Pixels>) -> Option<f32> {
        let bounds = *self.0.borrow().get(&split)?;
        let s = find_split(&layout.root, split)?;
        let (origin, size, pos) = match s.axis {
            Axis::Horizontal => (bounds.origin.x, bounds.size.width, at.x),
            Axis::Vertical => (bounds.origin.y, bounds.size.height, at.y),
        };
        let size = f32::from(size);
        if size <= 0.0 || index + 1 >= s.ratios.len() {
            return None;
        }
        let before: f32 = s.ratios[..index].iter().sum();
        let pair = s.ratios[index] + s.ratios[index + 1];
        let start = f32::from(origin) + before * size;
        Some(((f32::from(pos) - start) / (pair * size)).clamp(0.0, 1.0))
    }
}

fn find_split(node: &Node, id: u64) -> Option<&vibevalley_workspace::Split> {
    match node {
        Node::Split(s) if s.id == id => Some(s),
        Node::Split(s) => s.children.iter().find_map(|c| find_split(c, id)),
        Node::Group(_) => None,
    }
}

/// Default shell-generated titles that add noise in tabs and the sidebar:
/// `user@host`, `user@host:~/dir`, `zsh — user@host`, bare paths (`~/...`, `/...`),
/// or raw shell paths (`/bin/zsh`, `-zsh`).
pub(crate) fn is_default_title(title: &str) -> bool {
    let trimmed = title.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.starts_with("~/") || trimmed.starts_with('/') || trimmed == "~" {
        return true;
    }
    let bare = trimmed.trim_start_matches('-').rsplit('/').next().unwrap_or(trimmed);
    if matches!(bare, "zsh" | "bash" | "sh" | "fish" | "nu" | "pwsh" | "login") {
        return true;
    }
    trimmed.split_whitespace().any(|tok| {
        let tok = tok.trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | ':' | ','));
        tok.contains('@') && !tok.starts_with('@') && tok.split_once('@').is_some_and(|(u, h)| !u.is_empty() && !h.is_empty() && !u.contains('/'))
    })
}

pub(crate) fn shell_name() -> String {
    std::env::var("SHELL")
        .ok()
        .and_then(|s| s.rsplit('/').next().map(String::from))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "shell".into())
}

pub(crate) fn chat_runtime_label(runtime: &str) -> &str {
    match runtime {
        "antigravity" => "Antigravity",
        "claude" => "Claude",
        "codex" => "Codex",
        other if !other.is_empty() => other,
        _ => "Chat",
    }
}

const POLICY_META: &str = concat!(
    "<meta http-equiv=\"Content-Security-Policy\" content=\"",
    "default-src 'none'; ",
    "script-src 'unsafe-inline'; ",
    "style-src 'unsafe-inline'; ",
    "img-src data: blob:; ",
    "font-src data:; ",
    "media-src data: blob:; ",
    "connect-src 'none'; ",
    "form-action 'none'; ",
    "base-uri 'none'",
    "\">",
);

/// Places a trusted doctype and CSP before untrusted HTML, including comments and raw-text elements.
pub fn with_policy(page: &str) -> String {
    format!("<!doctype html>{POLICY_META}{page}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regression_policy_precedes_all_untrusted_html() {
        for page in [
            "<html><head><title>x</title></head></html>",
            "<!doctype html><p>x</p>",
            "<p>x</p>",
            "<!doctype html><!-- <head> --><html><head></head></html>",
            "<script>const example = '<head>';</script>",
            "<textarea><head></textarea>",
            "<template><head></head></template>",
        ] {
            assert_eq!(with_policy(page), format!("<!doctype html>{POLICY_META}{page}"));
        }
    }
}
