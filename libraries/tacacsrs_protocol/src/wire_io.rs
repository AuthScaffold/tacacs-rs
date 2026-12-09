//! Zero-copy slice cursor and exact framing helpers for TACACS+ packet bodies.

pub(crate) fn validate_printable_ascii(bytes: &[u8], field: &str) -> anyhow::Result<()> {
    // Typed codecs use this rule. Raw proxy framing deliberately bypasses it:
    // policing peer text can break otherwise working legacy AAA exchanges.
    anyhow::ensure!(
        bytes
            .iter()
            .all(|&byte| byte.is_ascii_graphic() || byte == b' '),
        "{field} must contain only printable US-ASCII"
    );
    Ok(())
}

/// Sequential borrowed reader over one complete TACACS+ packet body.
pub(crate) struct WireReader<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> WireReader<'a> {
    #[must_use]
    pub(crate) const fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    pub(crate) fn ensure_exact_length(&self, expected: usize, kind: &str) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.data.len() == expected,
            "invalid {kind} body length: expected {expected}, actual {}",
            self.data.len()
        );
        Ok(())
    }

    pub(crate) fn read_u8(&mut self, context: &'static str) -> anyhow::Result<u8> {
        let Some(&byte) = self.data.get(self.offset) else {
            anyhow::bail!("{context}: unexpected end of buffer");
        };
        self.offset += 1;
        Ok(byte)
    }

    pub(crate) fn read_u16(&mut self, context: &'static str) -> anyhow::Result<u16> {
        let bytes = self.read_bytes(2, context)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    pub(crate) fn read_bytes(
        &mut self,
        len: usize,
        context: &'static str,
    ) -> anyhow::Result<&'a [u8]> {
        let Some(end) = self.offset.checked_add(len) else {
            anyhow::bail!("{context}: length overflow");
        };
        let Some(slice) = self.data.get(self.offset..end) else {
            anyhow::bail!("{context}: the remaining buffer is too short");
        };
        self.offset = end;
        Ok(slice)
    }

    pub(crate) fn read_ascii(
        &mut self,
        len: usize,
        field: &'static str,
    ) -> anyhow::Result<&'a str> {
        let slice = self.read_bytes(len, field)?;
        validate_printable_ascii(slice, field)?;
        Ok(std::str::from_utf8(slice).expect("printable US-ASCII is valid UTF-8"))
    }

    pub(crate) fn finish(self, kind: &str) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.offset == self.data.len(),
            "invalid {kind} body length: expected {}, actual {}",
            self.offset,
            self.data.len()
        );
        Ok(())
    }
}

/// Iterates validated printable US-ASCII arguments described by 1-byte length octets.
pub(crate) struct WireArgIter<'a> {
    lengths: &'a [u8],
    payload: &'a [u8],
    offset: usize,
}

impl<'a> WireArgIter<'a> {
    #[must_use]
    pub(crate) const fn new(lengths: &'a [u8], payload: &'a [u8]) -> Self {
        Self {
            lengths,
            payload,
            offset: 0,
        }
    }
}

impl<'a> Iterator for WireArgIter<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        let (&len, rest) = self.lengths.split_first()?;
        self.lengths = rest;
        let end = self.offset + usize::from(len);
        let raw = &self.payload[self.offset..end];
        self.offset = end;
        Some(std::str::from_utf8(raw).expect("validated printable US-ASCII argument slice"))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.lengths.len(), Some(self.lengths.len()))
    }
}

impl ExactSizeIterator for WireArgIter<'_> {}
