//! Strict First-Match-Wins Clash rule engine with `no-resolve` semantics,
//! compact OpenWrt-friendly GeoIP/GeoSite storage, and lock-free `ArcSwap` hot swap.

use std::{
    collections::HashSet,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
    sync::Arc,
};

use arc_swap::ArcSwap;
use cidr::{Ipv4Cidr, Ipv6Cidr};

use super::{
    config::{CatProxyConfig, RuleFileBehavior},
    yaml::{YamlError, parse_clash_rule_file},
};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PolicyTarget {
    Direct,
    Reject,
    ExitGroup(String),
}

impl PolicyTarget {
    pub fn parse(
        file: &str,
        line: usize,
        raw: &str,
        cfg: &CatProxyConfig,
    ) -> Result<Self, YamlError> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("DIRECT") {
            return Ok(Self::Direct);
        }
        if trimmed.eq_ignore_ascii_case("REJECT") {
            return Ok(Self::Reject);
        }
        if trimmed.eq_ignore_ascii_case("default") {
            return Ok(Self::ExitGroup("default".to_owned()));
        }
        if cfg.exits.contains_key(trimmed) {
            return Ok(Self::ExitGroup(trimmed.to_owned()));
        }
        Err(YamlError::new(
            file,
            line,
            format!(
                "unknown target group `{trimmed}` (expected `DIRECT`, `REJECT`, `default`, or a group declared under `exits:`)"
            ),
        ))
    }

    pub fn is_direct(&self) -> bool {
        matches!(self, Self::Direct)
    }

    pub fn is_reject(&self) -> bool {
        matches!(self, Self::Reject)
    }

    pub fn exit_group_name(&self) -> Option<&str> {
        match self {
            Self::ExitGroup(name) => Some(name.as_str()),
            _ => None,
        }
    }

    /// Priority for `IpDecisionCache` conflict resolution:
    /// `REJECT (4) > dedicated exit group (3) > default (2) > DIRECT (1)`.
    pub fn cache_priority(&self) -> u8 {
        match self {
            Self::Reject => 4,
            Self::ExitGroup(name) if !name.eq_ignore_ascii_case("default") => 3,
            Self::ExitGroup(_) => 2,
            Self::Direct => 1,
        }
    }
}

impl fmt::Display for PolicyTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Direct => f.write_str("DIRECT"),
            Self::Reject => f.write_str("REJECT"),
            Self::ExitGroup(name) => f.write_str(name),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleKind {
    Domain(Box<str>),
    DomainSuffix(Box<str>),
    DomainKeyword(Box<str>),
    IpCidr(Ipv4Cidr),
    IpCidr6(Ipv6Cidr),
    GeoIp(GeoIpCode),
    GeoSiteCn,
    Match,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeoIpCode {
    Cn,
    Private,
}

impl RuleKind {
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Domain(_) => "DOMAIN",
            Self::DomainSuffix(_) => "DOMAIN-SUFFIX",
            Self::DomainKeyword(_) => "DOMAIN-KEYWORD",
            Self::IpCidr(_) => "IP-CIDR",
            Self::IpCidr6(_) => "IP-CIDR6",
            Self::GeoIp(_) => "GEOIP",
            Self::GeoSiteCn => "GEOSITE",
            Self::Match => "MATCH",
        }
    }

    pub fn is_ip_rule(&self) -> bool {
        matches!(self, Self::IpCidr(_) | Self::IpCidr6(_) | Self::GeoIp(_))
    }

    pub fn is_domain_rule(&self) -> bool {
        matches!(
            self,
            Self::Domain(_) | Self::DomainSuffix(_) | Self::DomainKeyword(_) | Self::GeoSiteCn
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSource {
    pub file: Arc<str>,
    pub line: usize,
    pub raw: Box<str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledRule {
    pub index: usize,
    pub kind: RuleKind,
    pub target: PolicyTarget,
    pub no_resolve: bool,
    pub source: RuleSource,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMatch {
    pub index: usize,
    pub rule_type: &'static str,
    pub target: PolicyTarget,
    pub no_resolve: bool,
    pub source: RuleSource,
    pub skipped_no_resolve: Vec<RuleSource>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsEvalOutcome {
    Matched(RuleMatch),
    NeedIpResolve {
        resume_from: usize,
        trigger_source: RuleSource,
        skipped_no_resolve: Vec<RuleSource>,
    },
    NoMatch {
        skipped_no_resolve: Vec<RuleSource>,
    },
}

/// Compact sorted-interval IP database for `GEOIP,CN`.
#[derive(Debug, Clone, Default)]
pub struct GeoIpCn {
    v4_intervals: Vec<(u32, u32)>,
    v6_intervals: Vec<(u128, u128)>,
    v4_cidrs: Vec<Ipv4Cidr>,
}

impl GeoIpCn {
    pub fn load_from_file(path: &Path) -> Result<Self, YamlError> {
        let file = path.display().to_string();
        let content = std::fs::read_to_string(path).map_err(|e| {
            YamlError::new(&file, 1, format!("failed to read geoip-cn-file: {e}"))
        })?;
        Self::parse_str(&file, &content)
    }

    pub fn parse_str(file: &str, input: &str) -> Result<Self, YamlError> {
        let mut v4_raw = Vec::new();
        let mut v6_raw = Vec::new();
        let mut v4_cidrs = Vec::new();

        for (idx, raw_line) in input.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = raw_line.split('#').next().unwrap_or("").trim();
            if trimmed.is_empty() || trimmed.starts_with("//") {
                continue;
            }
            if let Ok(cidr4) = trimmed.parse::<Ipv4Cidr>() {
                let start = u32::from(cidr4.first_address());
                let end = u32::from(cidr4.last_address());
                v4_raw.push((start, end));
                v4_cidrs.push(cidr4);
            } else if let Ok(cidr6) = trimmed.parse::<Ipv6Cidr>() {
                let start = u128::from(cidr6.first_address());
                let end = u128::from(cidr6.last_address());
                v6_raw.push((start, end));
            } else {
                return Err(YamlError::new(
                    file,
                    line_no,
                    format!("invalid CIDR entry `{trimmed}` in geoip-cn-file"),
                ));
            }
        }

        Ok(Self {
            v4_intervals: merge_intervals_u32(v4_raw),
            v6_intervals: merge_intervals_u128(v6_raw),
            v4_cidrs,
        })
    }

    pub fn contains_v4(&self, ip: Ipv4Addr) -> bool {
        let v = u32::from(ip);
        let idx = self.v4_intervals.partition_point(|&(start, _)| start <= v);
        idx > 0 && v <= self.v4_intervals[idx - 1].1
    }

    pub fn contains_v6(&self, ip: Ipv6Addr) -> bool {
        let v = u128::from(ip);
        let idx = self.v6_intervals.partition_point(|&(start, _)| start <= v);
        idx > 0 && v <= self.v6_intervals[idx - 1].1
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.contains_v4(v4),
            IpAddr::V6(v6) => self.contains_v6(v6),
        }
    }

    pub fn v4_cidrs(&self) -> &[Ipv4Cidr] {
        &self.v4_cidrs
    }
}

fn merge_intervals_u32(mut intervals: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    if intervals.is_empty() {
        return intervals;
    }
    intervals.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(intervals.len());
    for (start, end) in intervals {
        if let Some(last) = merged.last_mut()
            && start <= last.1.saturating_add(1)
        {
            if end > last.1 {
                last.1 = end;
            }
            continue;
        }
        merged.push((start, end));
    }
    merged
}

fn merge_intervals_u128(mut intervals: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    if intervals.is_empty() {
        return intervals;
    }
    intervals.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(intervals.len());
    for (start, end) in intervals {
        if let Some(last) = merged.last_mut()
            && start <= last.1.saturating_add(1)
        {
            if end > last.1 {
                last.1 = end;
            }
            continue;
        }
        merged.push((start, end));
    }
    merged
}

/// Compact domain set for `GEOSITE,cn`.
#[derive(Debug, Clone, Default)]
pub struct GeoSiteCn {
    exact: HashSet<Box<str>>,
    suffixes: HashSet<Box<str>>,
    keywords: Vec<Box<str>>,
}

impl GeoSiteCn {
    pub fn load_from_file(path: &Path) -> Result<Self, YamlError> {
        let file = path.display().to_string();
        let content = std::fs::read_to_string(path).map_err(|e| {
            YamlError::new(&file, 1, format!("failed to read geosite-cn-file: {e}"))
        })?;
        Self::parse_str(&file, &content)
    }

    pub fn parse_str(file: &str, input: &str) -> Result<Self, YamlError> {
        let mut set = Self::default();
        for (idx, raw_line) in input.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = raw_line.split('#').next().unwrap_or("").trim();
            if trimmed.is_empty() || trimmed.starts_with("//") {
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("full:") {
                let d = normalize_domain(rest);
                if d.is_empty() {
                    return Err(YamlError::new(file, line_no, "empty `full:` domain entry"));
                }
                set.exact.insert(d.into_boxed_str());
            } else if let Some(rest) = trimmed.strip_prefix("domain:") {
                let d = normalize_domain(rest);
                if d.is_empty() {
                    return Err(YamlError::new(file, line_no, "empty `domain:` entry"));
                }
                set.suffixes.insert(d.into_boxed_str());
            } else if let Some(rest) = trimmed.strip_prefix("keyword:") {
                let kw = rest.trim().to_ascii_lowercase();
                if kw.is_empty() {
                    return Err(YamlError::new(file, line_no, "empty `keyword:` entry"));
                }
                set.keywords.push(kw.into_boxed_str());
            } else if let Some(rest) = trimmed.strip_prefix("+.").or_else(|| trimmed.strip_prefix('.'))
            {
                let d = normalize_domain(rest);
                if d.is_empty() {
                    return Err(YamlError::new(file, line_no, "empty suffix domain entry"));
                }
                set.suffixes.insert(d.into_boxed_str());
            } else {
                let d = normalize_domain(trimmed);
                if d.is_empty() {
                    return Err(YamlError::new(file, line_no, "empty domain entry"));
                }
                set.suffixes.insert(d.into_boxed_str());
            }
        }
        Ok(set)
    }

    pub fn matches(&self, normalized_domain: &str) -> bool {
        if self.exact.contains(normalized_domain) {
            return true;
        }
        if !self.suffixes.is_empty() {
            let mut cur = normalized_domain;
            loop {
                if self.suffixes.contains(cur) {
                    return true;
                }
                match cur.find('.') {
                    Some(dot) => cur = &cur[dot + 1..],
                    None => break,
                }
            }
        }
        for kw in &self.keywords {
            if normalized_domain.contains(kw.as_ref()) {
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Clone)]
pub struct CompiledRuleEngine {
    rules: Vec<CompiledRule>,
    geoip_cn: GeoIpCn,
    geosite_cn: GeoSiteCn,
}

impl CompiledRuleEngine {
    pub fn compile(cfg: &CatProxyConfig) -> Result<Self, YamlError> {
        let geoip_cn = match &cfg.geoip_cn_file {
            Some(path) => GeoIpCn::load_from_file(path)?,
            None => GeoIpCn::default(),
        };
        let geosite_cn = match &cfg.geosite_cn_file {
            Some(path) => GeoSiteCn::load_from_file(path)?,
            None => GeoSiteCn::default(),
        };

        let mut rules = Vec::new();

        // 1. Load external rule-files in declared order.
        for rf in &cfg.rule_files {
            let rf_file_str = rf.path.display().to_string();
            let content = std::fs::read_to_string(&rf.path).map_err(|e| {
                YamlError::new(
                    &cfg.source_file,
                    rf.line,
                    format!("failed to read rule file `{rf_file_str}`: {e}"),
                )
            })?;
            let is_yaml = matches!(
                rf.path.extension().and_then(|e| e.to_str()).map(|s| s.to_ascii_lowercase()).as_deref(),
                Some("yaml" | "yml")
            );
            let raw_lines = parse_clash_rule_file(&rf_file_str, &content, is_yaml)?;
            let file_arc: Arc<str> = Arc::from(rf_file_str.as_str());
            let default_target = match &rf.target {
                Some(t) => Some(PolicyTarget::parse(&cfg.source_file, rf.line, t, cfg)?),
                None => None,
            };

            for raw in raw_lines {
                let compiled = parse_rule_with_behavior(
                    &file_arc,
                    raw.line,
                    &raw.text,
                    rf.behavior,
                    default_target.as_ref(),
                    rf.no_resolve,
                    cfg,
                    rules.len(),
                )?;
                rules.push(compiled);
            }
        }

        // 2. Load inline `rules:` in declared order.
        let main_file_arc: Arc<str> = Arc::from(cfg.source_file.as_str());
        for entry in &cfg.rules {
            let compiled = parse_classical_rule(
                &main_file_arc,
                entry.line,
                &entry.raw,
                None,
                false,
                cfg,
                rules.len(),
            )?;
            rules.push(compiled);
        }

        Ok(Self {
            rules,
            geoip_cn,
            geosite_cn,
        })
    }

    pub fn rules(&self) -> &[CompiledRule] {
        &self.rules
    }

    pub fn geoip_cn(&self) -> &GeoIpCn {
        &self.geoip_cn
    }

    pub fn geosite_cn(&self) -> &GeoSiteCn {
        &self.geosite_cn
    }

    /// Static IPv4 CIDRs that target an exit group (useful for `dynamic_32` bare-IP pre-installation).
    pub fn static_proxy_v4_cidrs(&self) -> Vec<Ipv4Cidr> {
        let mut out = Vec::new();
        for rule in &self.rules {
            if let RuleKind::IpCidr(cidr) = rule.kind
                && rule.target.exit_group_name().is_some()
            {
                out.push(cidr);
            }
        }
        out
    }

    /// Evaluate a domain query in strict First-Match-Wins order (DNS phase, before IP resolution).
    pub fn eval_domain(&self, domain: &str) -> DnsEvalOutcome {
        let norm = normalize_domain(domain);
        let mut skipped_no_resolve = Vec::new();

        for rule in &self.rules {
            match &rule.kind {
                RuleKind::Domain(d) => {
                    if norm == d.as_ref() {
                        return DnsEvalOutcome::Matched(rule_match(rule, skipped_no_resolve));
                    }
                }
                RuleKind::DomainSuffix(suffix) => {
                    if domain_matches_suffix(&norm, suffix) {
                        return DnsEvalOutcome::Matched(rule_match(rule, skipped_no_resolve));
                    }
                }
                RuleKind::DomainKeyword(kw) => {
                    if norm.contains(kw.as_ref()) {
                        return DnsEvalOutcome::Matched(rule_match(rule, skipped_no_resolve));
                    }
                }
                RuleKind::GeoSiteCn => {
                    if self.geosite_cn.matches(&norm) {
                        return DnsEvalOutcome::Matched(rule_match(rule, skipped_no_resolve));
                    }
                }
                RuleKind::IpCidr(_) | RuleKind::IpCidr6(_) | RuleKind::GeoIp(_) => {
                    if rule.no_resolve {
                        skipped_no_resolve.push(rule.source.clone());
                    } else {
                        return DnsEvalOutcome::NeedIpResolve {
                            resume_from: rule.index,
                            trigger_source: rule.source.clone(),
                            skipped_no_resolve,
                        };
                    }
                }
                RuleKind::Match => {
                    return DnsEvalOutcome::Matched(rule_match(rule, skipped_no_resolve));
                }
            }
        }

        DnsEvalOutcome::NoMatch { skipped_no_resolve }
    }

    /// Resume evaluation from `start_index` after pre-resolving `ips` for `domain`.
    pub fn eval_domain_with_ips(
        &self,
        domain: &str,
        ips: &[IpAddr],
        start_index: usize,
        mut skipped_no_resolve: Vec<RuleSource>,
    ) -> Option<RuleMatch> {
        let norm = normalize_domain(domain);
        for rule in self.rules.iter().skip(start_index) {
            let matched = match &rule.kind {
                RuleKind::Domain(d) => norm == d.as_ref(),
                RuleKind::DomainSuffix(suffix) => domain_matches_suffix(&norm, suffix),
                RuleKind::DomainKeyword(kw) => norm.contains(kw.as_ref()),
                RuleKind::GeoSiteCn => self.geosite_cn.matches(&norm),
                RuleKind::IpCidr(_) | RuleKind::IpCidr6(_) | RuleKind::GeoIp(_) => {
                    if rule.no_resolve {
                        skipped_no_resolve.push(rule.source.clone());
                        false
                    } else {
                        ips.iter().any(|&ip| self.rule_matches_ip(&rule.kind, ip))
                    }
                }
                RuleKind::Match => true,
            };
            if matched {
                return Some(rule_match(rule, skipped_no_resolve));
            }
        }
        None
    }

    /// Evaluate a bare IP address (L3 phase): skips domain rules, evaluates all IP rules
    /// regardless of `no-resolve`, and `MATCH`/`FINAL` in strict order.
    pub fn eval_ip(&self, ip: IpAddr) -> Option<RuleMatch> {
        for rule in &self.rules {
            let matched = match &rule.kind {
                RuleKind::IpCidr(_) | RuleKind::IpCidr6(_) | RuleKind::GeoIp(_) => {
                    self.rule_matches_ip(&rule.kind, ip)
                }
                RuleKind::Match => true,
                RuleKind::Domain(_)
                | RuleKind::DomainSuffix(_)
                | RuleKind::DomainKeyword(_)
                | RuleKind::GeoSiteCn => false,
            };
            if matched {
                return Some(rule_match(rule, Vec::new()));
            }
        }
        None
    }

    fn rule_matches_ip(&self, kind: &RuleKind, ip: IpAddr) -> bool {
        match (kind, ip) {
            (RuleKind::IpCidr(cidr), IpAddr::V4(v4)) => cidr.contains(&v4),
            (RuleKind::IpCidr6(cidr), IpAddr::V6(v6)) => cidr.contains(&v6),
            (RuleKind::GeoIp(GeoIpCode::Cn), addr) => self.geoip_cn.contains(addr),
            (RuleKind::GeoIp(GeoIpCode::Private), addr) => is_private_ip(addr),
            _ => false,
        }
    }
}

/// Lock-free hot-swappable handle to `CompiledRuleEngine`.
#[derive(Clone)]
pub struct RuleEngineHandle {
    inner: Arc<ArcSwap<CompiledRuleEngine>>,
}

impl RuleEngineHandle {
    pub fn new(engine: CompiledRuleEngine) -> Self {
        Self {
            inner: Arc::new(ArcSwap::from_pointee(engine)),
        }
    }

    pub fn from_arc(engine: Arc<CompiledRuleEngine>) -> Self {
        Self {
            inner: Arc::new(ArcSwap::from(engine)),
        }
    }

    pub fn load(&self) -> arc_swap::Guard<Arc<CompiledRuleEngine>> {
        self.inner.load()
    }

    pub fn swap(&self, next: CompiledRuleEngine) -> Arc<CompiledRuleEngine> {
        self.inner.swap(Arc::new(next))
    }

    pub fn swap_arc(&self, next: Arc<CompiledRuleEngine>) -> Arc<CompiledRuleEngine> {
        self.inner.swap(next)
    }
}

fn rule_match(rule: &CompiledRule, skipped_no_resolve: Vec<RuleSource>) -> RuleMatch {
    RuleMatch {
        index: rule.index,
        rule_type: rule.kind.type_name(),
        target: rule.target.clone(),
        no_resolve: rule.no_resolve,
        source: rule.source.clone(),
        skipped_no_resolve,
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_rule_with_behavior(
    file: &Arc<str>,
    line: usize,
    raw: &str,
    behavior: RuleFileBehavior,
    default_target: Option<&PolicyTarget>,
    default_no_resolve: bool,
    cfg: &CatProxyConfig,
    index: usize,
) -> Result<CompiledRule, YamlError> {
    match behavior {
        RuleFileBehavior::Classical => {
            parse_classical_rule(file, line, raw, default_target, default_no_resolve, cfg, index)
        }
        RuleFileBehavior::Domain => {
            let target = default_target.cloned().ok_or_else(|| {
                YamlError::new(
                    file.as_ref(),
                    line,
                    "rule file with behavior `domain` requires `target`",
                )
            })?;
            let trimmed = raw.trim();
            let kind = if let Some(rest) =
                trimmed.strip_prefix("+.").or_else(|| trimmed.strip_prefix('.'))
            {
                let d = normalize_domain(rest);
                if d.is_empty() {
                    return Err(YamlError::new(file.as_ref(), line, "empty domain suffix"));
                }
                RuleKind::DomainSuffix(d.into_boxed_str())
            } else {
                let d = normalize_domain(trimmed);
                if d.is_empty() {
                    return Err(YamlError::new(file.as_ref(), line, "empty domain"));
                }
                RuleKind::Domain(d.into_boxed_str())
            };
            Ok(CompiledRule {
                index,
                kind,
                target,
                no_resolve: false,
                source: RuleSource {
                    file: file.clone(),
                    line,
                    raw: raw.into(),
                },
            })
        }
        RuleFileBehavior::IpCidr => {
            let target = default_target.cloned().ok_or_else(|| {
                YamlError::new(
                    file.as_ref(),
                    line,
                    "rule file with behavior `ipcidr` requires `target`",
                )
            })?;
            let trimmed = raw.trim();
            let kind = if let Ok(v4) = trimmed.parse::<Ipv4Cidr>() {
                RuleKind::IpCidr(v4)
            } else if let Ok(v6) = trimmed.parse::<Ipv6Cidr>() {
                RuleKind::IpCidr6(v6)
            } else {
                return Err(YamlError::new(
                    file.as_ref(),
                    line,
                    format!("invalid CIDR `{trimmed}` in ipcidr rule file"),
                ));
            };
            Ok(CompiledRule {
                index,
                kind,
                target,
                no_resolve: default_no_resolve,
                source: RuleSource {
                    file: file.clone(),
                    line,
                    raw: raw.into(),
                },
            })
        }
    }
}

fn parse_classical_rule(
    file: &Arc<str>,
    line: usize,
    raw: &str,
    default_target: Option<&PolicyTarget>,
    default_no_resolve: bool,
    cfg: &CatProxyConfig,
    index: usize,
) -> Result<CompiledRule, YamlError> {
    let parts: Vec<&str> = raw.split(',').map(str::trim).collect();
    if parts.is_empty() || parts[0].is_empty() {
        return Err(YamlError::new(file.as_ref(), line, "empty rule entry"));
    }
    let rule_type = parts[0].to_ascii_uppercase();

    let (kind, target, no_resolve) = match rule_type.as_str() {
        "MATCH" | "FINAL" => {
            if parts.len() != 2 {
                return Err(YamlError::new(
                    file.as_ref(),
                    line,
                    format!("`{rule_type}` expects 2 comma-separated fields: `{rule_type},TARGET`"),
                ));
            }
            let target = PolicyTarget::parse(file.as_ref(), line, parts[1], cfg)?;
            (RuleKind::Match, target, false)
        }
        "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "GEOSITE" => {
            let (value, target) = match parts.len() {
                2 => {
                    let t = default_target.cloned().ok_or_else(|| {
                        YamlError::new(
                            file.as_ref(),
                            line,
                            format!("`{rule_type}` rule requires a target: `{rule_type},VALUE,TARGET`"),
                        )
                    })?;
                    (parts[1], t)
                }
                3 => (
                    parts[1],
                    PolicyTarget::parse(file.as_ref(), line, parts[2], cfg)?,
                ),
                _ => {
                    return Err(YamlError::new(
                        file.as_ref(),
                        line,
                        format!("invalid field count for `{rule_type}` rule `{raw}`"),
                    ));
                }
            };
            let kind = match rule_type.as_str() {
                "DOMAIN" => {
                    let d = normalize_domain(value);
                    if d.is_empty() {
                        return Err(YamlError::new(file.as_ref(), line, "empty DOMAIN value"));
                    }
                    RuleKind::Domain(d.into_boxed_str())
                }
                "DOMAIN-SUFFIX" => {
                    let d = normalize_domain(value.trim_start_matches('.'));
                    if d.is_empty() {
                        return Err(YamlError::new(
                            file.as_ref(),
                            line,
                            "empty DOMAIN-SUFFIX value",
                        ));
                    }
                    RuleKind::DomainSuffix(d.into_boxed_str())
                }
                "DOMAIN-KEYWORD" => {
                    let kw = value.to_ascii_lowercase();
                    if kw.is_empty() {
                        return Err(YamlError::new(
                            file.as_ref(),
                            line,
                            "empty DOMAIN-KEYWORD value",
                        ));
                    }
                    RuleKind::DomainKeyword(kw.into_boxed_str())
                }
                "GEOSITE" => {
                    if !value.eq_ignore_ascii_case("cn") {
                        return Err(YamlError::new(
                            file.as_ref(),
                            line,
                            format!(
                                "unsupported GEOSITE category `{value}` (MVP v1 supports `cn`)"
                            ),
                        ));
                    }
                    RuleKind::GeoSiteCn
                }
                _ => unreachable!(),
            };
            (kind, target, false)
        }
        "IP-CIDR" | "IP-CIDR6" | "GEOIP" => {
            let (value, target, mut no_resolve) = match parts.len() {
                2 => {
                    let t = default_target.cloned().ok_or_else(|| {
                        YamlError::new(
                            file.as_ref(),
                            line,
                            format!("`{rule_type}` rule requires a target"),
                        )
                    })?;
                    (parts[1], t, default_no_resolve)
                }
                3 => {
                    if parts[2].eq_ignore_ascii_case("no-resolve") {
                        let t = default_target.cloned().ok_or_else(|| {
                            YamlError::new(
                                file.as_ref(),
                                line,
                                format!("`{rule_type}` rule requires a target before `no-resolve`"),
                            )
                        })?;
                        (parts[1], t, true)
                    } else {
                        (
                            parts[1],
                            PolicyTarget::parse(file.as_ref(), line, parts[2], cfg)?,
                            default_no_resolve,
                        )
                    }
                }
                4 => {
                    if !parts[3].eq_ignore_ascii_case("no-resolve") {
                        return Err(YamlError::new(
                            file.as_ref(),
                            line,
                            format!(
                                "unsupported option `{}` on `{rule_type}` rule (only `no-resolve` is supported)",
                                parts[3]
                            ),
                        ));
                    }
                    (
                        parts[1],
                        PolicyTarget::parse(file.as_ref(), line, parts[2], cfg)?,
                        true,
                    )
                }
                _ => {
                    return Err(YamlError::new(
                        file.as_ref(),
                        line,
                        format!("invalid field count for `{rule_type}` rule `{raw}`"),
                    ));
                }
            };
            if default_no_resolve {
                no_resolve = true;
            }
            let kind = match rule_type.as_str() {
                "IP-CIDR" => {
                    let cidr = value.parse::<Ipv4Cidr>().map_err(|_| {
                        YamlError::new(
                            file.as_ref(),
                            line,
                            format!("invalid IPv4 CIDR `{value}`"),
                        )
                    })?;
                    RuleKind::IpCidr(cidr)
                }
                "IP-CIDR6" => {
                    let cidr = value.parse::<Ipv6Cidr>().map_err(|_| {
                        YamlError::new(
                            file.as_ref(),
                            line,
                            format!("invalid IPv6 CIDR `{value}`"),
                        )
                    })?;
                    RuleKind::IpCidr6(cidr)
                }
                "GEOIP" => {
                    let code = match value.to_ascii_uppercase().as_str() {
                        "CN" => GeoIpCode::Cn,
                        "PRIVATE" => GeoIpCode::Private,
                        other => {
                            return Err(YamlError::new(
                                file.as_ref(),
                                line,
                                format!(
                                    "unsupported GEOIP code `{other}` (MVP v1 supports `CN` and `PRIVATE`)"
                                ),
                            ));
                        }
                    };
                    RuleKind::GeoIp(code)
                }
                _ => unreachable!(),
            };
            (kind, target, no_resolve)
        }
        other => {
            return Err(YamlError::new(
                file.as_ref(),
                line,
                format!(
                    "unsupported rule type `{other}` (supported: DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, IP-CIDR, IP-CIDR6, GEOIP, GEOSITE, MATCH, FINAL)"
                ),
            ));
        }
    };

    Ok(CompiledRule {
        index,
        kind,
        target,
        no_resolve,
        source: RuleSource {
            file: file.clone(),
            line,
            raw: raw.into(),
        },
    })
}

pub fn normalize_domain(raw: &str) -> String {
    raw.trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

pub fn domain_matches_suffix(normalized_domain: &str, normalized_suffix: &str) -> bool {
    if normalized_domain == normalized_suffix {
        return true;
    }
    normalized_domain
        .strip_suffix(normalized_suffix)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_multicast()
                || (octets[0] == 100 && (octets[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
    }
}
