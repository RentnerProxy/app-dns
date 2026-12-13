use crate::Error;

/// A zone and exact TXT owner selected by a trusted caller for this challenge.
/// A delegated owner is accepted only when the caller supplied that exact name.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Scope {
    zone_id: String,
    zone_name: String,
    owner: String,
}

impl Scope {
    /// Build a scope from canonical SDK-form names, without a trailing dot.
    ///
    /// # Errors
    /// Reports an invalid ID, zone or owner, including a name outside the selected zone.
    pub fn new(zone_id: &str, zone_name: &str, owner: &str) -> Result<Self, Error> {
        if !valid_id(zone_id)
            || !valid_name(zone_name, false)
            || !valid_name(owner, true)
            || !owner.contains('.')
            || !(owner == zone_name
                || owner
                    .strip_suffix(zone_name)
                    .is_some_and(|prefix| prefix.ends_with('.')))
        {
            return Err(Error::InvalidScope);
        }
        Ok(Self {
            zone_id: zone_id.into(),
            zone_name: zone_name.into(),
            owner: owner.into(),
        })
    }

    pub fn zone_id(&self) -> &str {
        &self.zone_id
    }

    pub fn zone_name(&self) -> &str {
        &self.zone_name
    }

    pub fn owner(&self) -> &str {
        &self.owner
    }
}

/// A TXT value at the exact authorized owner. Deliberately has no debug representation.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct TxtRecord {
    scope: Scope,
    value: String,
}

impl TxtRecord {
    /// Construct a validated record, including when rehydrating a journal entry.
    ///
    /// # Errors
    /// Reports empty, oversized or non-printable TXT data.
    pub fn new(scope: Scope, value: &str) -> Result<Self, Error> {
        if !(1..=255).contains(&value.len()) || !value.bytes().all(|b| (b' '..=b'~').contains(&b)) {
            return Err(Error::InvalidRequest);
        }
        Ok(Self {
            scope,
            value: value.into(),
        })
    }

    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    pub fn value(&self) -> &str {
        &self.value
    }
}

/// The SDK's present payload after decoding, before validating against the authorized scope.
pub struct Present<'a> {
    pub challenge_id: &'a str,
    pub zone_id: &'a str,
    pub name: &'a str,
    pub value: &'a str,
}

pub(crate) fn valid_id(value: &str) -> bool {
    let alphanumeric = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    (1..=64).contains(&value.len())
        && value.bytes().next().is_some_and(alphanumeric)
        && value
            .bytes()
            .all(|b| alphanumeric(b) || matches!(b, b'_' | b'-'))
}

pub(crate) fn valid_name(name: &str, allow_service_labels: bool) -> bool {
    let mut labels = name.split('.').peekable();
    if name.len() > 253 {
        return false;
    }
    while let Some(label) = labels.next() {
        let allow_underscore = allow_service_labels && labels.peek().is_some();
        let eligible = |b: &u8| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || (*b == b'_' && allow_underscore)
        };
        let bytes = label.as_bytes();
        if !(1..=63).contains(&bytes.len())
            || !bytes.first().is_some_and(eligible)
            || !bytes.last().is_some_and(eligible)
            || !bytes.iter().all(|b| *b == b'-' || eligible(b))
        {
            return false;
        }
    }
    true
}
