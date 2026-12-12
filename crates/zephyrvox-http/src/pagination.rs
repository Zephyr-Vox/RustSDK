/// Standard pagination query parameters (`limit` and `offset`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PageQuery {
    /// Maximum items to return (`None` uses the server default).
    pub limit: Option<u64>,
    /// Zero-based item offset (`None` starts at `0`).
    pub offset: Option<u64>,
}

impl PageQuery {
    /// Creates a page query with explicit `limit` and `offset`.
    pub const fn new(limit: u64, offset: u64) -> Self {
        Self {
            limit: Some(limit),
            offset: Some(offset),
        }
    }

    /// Appends `limit` and `offset` pairs to `pairs`.
    pub(crate) fn append_pairs(&self, pairs: &mut Vec<(&str, String)>) {
        if let Some(limit) = self.limit {
            pairs.push(("limit", limit.to_string()));
        }
        if let Some(offset) = self.offset {
            pairs.push(("offset", offset.to_string()));
        }
    }
}

/// Formats a path with optional URL-encoded query parameters.
pub(crate) fn format_query_path(base: &str, pairs: &[(&str, String)]) -> String {
    if pairs.is_empty() {
        return base.to_owned();
    }
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        serializer.append_pair(k, v);
    }
    format!("{base}?{}", serializer.finish())
}
