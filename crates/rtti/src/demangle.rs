//! Pure-Rust MSVC x64 C++ RTTI `TypeDescriptor` name demangler.
//!
//! Decodes decorated MSVC RTTI type names (starting with `".?"`, such as `".?AVDerived@@"`,
//! `".?AUBaseA@@"`, `".?AVFoo@Bar@Baz@@"`, templates, pointers/references, cv-qualifiers,
//! function pointers, and anonymous namespaces) into clean readable C++ names while always
//! preserving the raw mangled string.

use serde::{Deserialize, Serialize};

/// Maximum recursive nesting depth while parsing malformed or deeply nested mangled names.
const MAX_PARSE_DEPTH: usize = 64;

/// High-level kind of a demangled MSVC RTTI type descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TypeKind {
    Class,
    Struct,
    Union,
    Enum,
    Pointer,
    Reference,
    Primitive,
    Unknown,
}

/// Demangled representation of an MSVC RTTI `TypeDescriptor::name`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DemangledType {
    /// Original raw NUL-stripped mangled string (e.g. `".?AVDerived@@"`).
    pub raw: String,
    /// Clean readable C++ type/class name (e.g. `"Derived"`, `"Baz::Bar::Foo"`).
    pub name: String,
    /// High-level RTTI type category.
    pub kind: TypeKind,
}

/// Demangle an MSVC RTTI `TypeDescriptor::name` (e.g. `".?AVDerived@@"`) into a clean
/// readable C++ name (e.g. `"Derived"`).
///
/// Always succeeds without panicking; unrecognized inputs fall back cleanly to the raw input.
pub fn demangle_rtti_name(mangled: &str) -> String {
    demangle_rtti_type(mangled).name
}

/// Demangle an MSVC RTTI `TypeDescriptor::name` into both a clean readable C++ name and
/// its [`TypeKind`], preserving the raw mangled string.
pub fn demangle_rtti_type(mangled: &str) -> DemangledType {
    let raw = mangled.trim_end_matches('\0').to_string();
    let Some(rest) = raw.strip_prefix(".?") else {
        return DemangledType {
            name: raw.clone(),
            raw,
            kind: TypeKind::Unknown,
        };
    };

    let mut parser = Parser::new(rest);
    if let Some((name, kind)) = parser.parse_rtti_root() {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return DemangledType {
                raw,
                name: trimmed.to_string(),
                kind,
            };
        }
    }

    DemangledType {
        name: raw.clone(),
        raw,
        kind: TypeKind::Unknown,
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct CvQuals {
    is_const: bool,
    is_volatile: bool,
}

impl CvQuals {
    fn format_prefix(self) -> &'static str {
        match (self.is_const, self.is_volatile) {
            (false, false) => "",
            (true, false) => "const ",
            (false, true) => "volatile ",
            (true, true) => "const volatile ",
        }
    }

    fn format_suffix(self) -> &'static str {
        match (self.is_const, self.is_volatile) {
            (false, false) => "",
            (true, false) => " const",
            (false, true) => " volatile",
            (true, true) => " const volatile",
        }
    }
}

struct Parser<'a> {
    input: &'a str,
    pos: usize,
    name_backrefs: Vec<String>,
    type_backrefs: Vec<String>,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            pos: 0,
            name_backrefs: Vec::with_capacity(10),
            type_backrefs: Vec::with_capacity(10),
            depth: 0,
        }
    }

    #[inline]
    fn rest(&self) -> &'a str {
        &self.input[self.pos..]
    }

    #[inline]
    fn peek(&self) -> Option<u8> {
        self.input.as_bytes().get(self.pos).copied()
    }

    #[inline]
    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    #[inline]
    fn starts_with(&self, prefix: &str) -> bool {
        self.rest().starts_with(prefix)
    }

    #[inline]
    fn consume(&mut self, prefix: &str) -> bool {
        if self.starts_with(prefix) {
            self.pos += prefix.len();
            true
        } else {
            false
        }
    }

    fn push_name_backref(&mut self, name: &str) {
        if self.name_backrefs.len() < 10 && !name.is_empty() {
            self.name_backrefs.push(name.to_string());
        }
    }

    fn push_type_backref(&mut self, ty: &str) {
        if self.type_backrefs.len() < 10 && !ty.is_empty() {
            self.type_backrefs.push(ty.to_string());
        }
    }

    /// Entry point after stripping `".?"`.
    ///
    /// MSVC RTTI type descriptors typically begin with a cv-storage code (`A`/`B`/`C`/`D`)
    /// before a class/struct/union/enum (`V`/`U`/`T`/`W`), or directly with pointer/ref/primitive
    /// encodings (`PEAV...`, `AEAV...`, `$$QEAV...`, `H`, etc.).
    fn parse_rtti_root(&mut self) -> Option<(String, TypeKind)> {
        // Check for `.?AV...`, `.?AU...`, `.?AT...`, `.?AW4...`, `.?BV...`, `.?CV...`, `.?DV...`
        // vs `.?AEAV...` (lvalue ref: `A` + `E` (`__ptr64`) + `A`/`B`/`C`/`D` pointee cv).
        if let Some(b) = self.peek() {
            match b {
                b'A' | b'B' | b'C' | b'D' => {
                    let saved = self.pos;
                    let quals = self.parse_cv_storage(b);
                    self.pos += 1;
                    // Look ahead: is the next byte a tag type (`V`/`U`/`T`/`W`), or a primitive/array?
                    match self.peek() {
                        Some(b'V' | b'U' | b'T' | b'W') => {
                            let (name, kind) = self.parse_tag_type()?;
                            return Some((format!("{}{name}", quals.format_prefix()), kind));
                        }
                        Some(b'E' | b'F' | b'I') if b == b'A' => {
                            // Likely lvalue reference `.?AEAVFoo@@` (x64 `__ptr64` ref).
                            self.pos = saved;
                            return self.parse_type();
                        }
                        Some(b'A' | b'B' | b'C' | b'D') if b == b'A' => {
                            // Could be 32-bit lvalue ref `.?AAVFoo@@`!
                            self.pos = saved;
                            return self.parse_type();
                        }
                        _ => {
                            // Primitive or qualified built-in type (e.g., `.?AH`, `.?BH`, `.?A_N`, `.?AX`).
                            if let Some((ty, kind)) = self.parse_type() {
                                return Some((format!("{}{ty}", quals.format_prefix()), kind));
                            }
                            self.pos = saved;
                        }
                    }
                }
                _ => {}
            }
        }

        self.parse_type()
    }

    fn parse_cv_storage(&self, b: u8) -> CvQuals {
        match b {
            b'B' => CvQuals {
                is_const: true,
                is_volatile: false,
            },
            b'C' => CvQuals {
                is_const: false,
                is_volatile: true,
            },
            b'D' => CvQuals {
                is_const: true,
                is_volatile: true,
            },
            _ => CvQuals::default(),
        }
    }

    /// Parse a full MSVC mangled type (tag types, pointers, references, primitives, function pointers).
    fn parse_type(&mut self) -> Option<(String, TypeKind)> {
        if self.depth >= MAX_PARSE_DEPTH {
            return None;
        }
        self.depth += 1;
        let result = self.parse_type_inner();
        self.depth -= 1;
        result
    }

    fn parse_type_inner(&mut self) -> Option<(String, TypeKind)> {
        // Type backreference `'0'..='9'` (primarily inside function parameter lists).
        if let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                let idx = (b - b'0') as usize;
                if let Some(prev) = self.type_backrefs.get(idx).cloned() {
                    self.pos += 1;
                    return Some((prev, TypeKind::Unknown));
                }
            }
        }

        // Special `$$` prefixes.
        if self.consume("$$Q") {
            // Rvalue reference `&&`
            let (pointee, _) = self.parse_pointer_or_ref_pointee()?;
            return Some((format!("{pointee}&&"), TypeKind::Reference));
        }
        if self.consume("$$R") {
            let (pointee, _) = self.parse_pointer_or_ref_pointee()?;
            return Some((format!("{pointee}&& volatile"), TypeKind::Reference));
        }
        if self.consume("$$T") {
            return Some(("std::nullptr_t".to_string(), TypeKind::Primitive));
        }
        if self.consume("$$C") {
            // Explicit cv-qualified type: `$$C` + cv + type
            let cv = self.bump().map(|b| self.parse_cv_storage(b)).unwrap_or_default();
            let (inner, kind) = self.parse_type()?;
            return Some((format!("{}{inner}", cv.format_prefix()), kind));
        }
        if self.consume("$$B") {
            // Array type decay/wrapper in templates
            return self.parse_type();
        }

        let b = self.peek()?;
        match b {
            // Tag types (class, struct, union, enum)
            b'V' | b'U' | b'T' | b'W' => self.parse_tag_type(),

            // Pointers (`P`, `Q` = const ptr, `R` = volatile ptr, `S` = const volatile ptr)
            b'P' | b'Q' | b'R' | b'S' => {
                self.pos += 1;
                let ptr_cv = match b {
                    b'Q' => CvQuals {
                        is_const: true,
                        is_volatile: false,
                    },
                    b'R' => CvQuals {
                        is_const: false,
                        is_volatile: true,
                    },
                    b'S' => CvQuals {
                        is_const: true,
                        is_volatile: true,
                    },
                    _ => CvQuals::default(),
                };
                self.skip_ptr_modifiers();
                // Function pointer: `P6...`
                if self.peek() == Some(b'6') {
                    self.pos += 1;
                    let sig = self.parse_function_ptr(ptr_cv)?;
                    return Some((sig, TypeKind::Pointer));
                }
                // Member pointer (`P8...`): best-effort fallback
                if self.peek() == Some(b'8') {
                    self.pos += 1;
                    let owner = self.parse_qualified_name()?;
                    let _cc = self.bump();
                    let (ret, _) = self.parse_type()?;
                    let params = self.parse_param_list();
                    return Some((
                        format!("{ret} ({owner}::*)({})", params.join(", ")),
                        TypeKind::Pointer,
                    ));
                }
                let (pointee, _) = self.parse_pointer_or_ref_pointee()?;
                Some((
                    format!("{pointee}*{}", ptr_cv.format_suffix()),
                    TypeKind::Pointer,
                ))
            }

            // Lvalue reference (`A` = `&`, `B` = `& volatile`)
            b'A' | b'B' => {
                self.pos += 1;
                let ref_cv = if b == b'B' {
                    CvQuals {
                        is_const: false,
                        is_volatile: true,
                    }
                } else {
                    CvQuals::default()
                };
                let (pointee, _) = self.parse_pointer_or_ref_pointee()?;
                Some((
                    format!("{pointee}&{}", ref_cv.format_suffix()),
                    TypeKind::Reference,
                ))
            }

            // Extended primitive types (`_N`, `_J`, `_K`, `_W`, `_S`, `_U`, ...)
            b'_' => {
                self.pos += 1;
                let code = self.bump()?;
                let name = match code {
                    b'N' => "bool",
                    b'D' => "__int8",
                    b'E' => "unsigned __int8",
                    b'F' => "__int16",
                    b'G' => "unsigned __int16",
                    b'H' => "__int32",
                    b'I' => "unsigned __int32",
                    b'J' => "__int64",
                    b'K' => "unsigned __int64",
                    b'L' => "__int128",
                    b'M' => "unsigned __int128",
                    b'Q' => "char8_t",
                    b'S' => "char16_t",
                    b'U' => "char32_t",
                    b'W' => "wchar_t",
                    _ => return None,
                };
                Some((name.to_string(), TypeKind::Primitive))
            }

            // Standard built-in primitive types
            b'C' => {
                self.pos += 1;
                Some(("signed char".to_string(), TypeKind::Primitive))
            }
            b'D' => {
                self.pos += 1;
                Some(("char".to_string(), TypeKind::Primitive))
            }
            b'E' => {
                self.pos += 1;
                Some(("unsigned char".to_string(), TypeKind::Primitive))
            }
            b'F' => {
                self.pos += 1;
                Some(("short".to_string(), TypeKind::Primitive))
            }
            b'G' => {
                self.pos += 1;
                Some(("unsigned short".to_string(), TypeKind::Primitive))
            }
            b'H' => {
                self.pos += 1;
                Some(("int".to_string(), TypeKind::Primitive))
            }
            b'I' => {
                self.pos += 1;
                Some(("unsigned int".to_string(), TypeKind::Primitive))
            }
            b'J' => {
                self.pos += 1;
                Some(("long".to_string(), TypeKind::Primitive))
            }
            b'K' => {
                self.pos += 1;
                Some(("unsigned long".to_string(), TypeKind::Primitive))
            }
            b'M' => {
                self.pos += 1;
                Some(("float".to_string(), TypeKind::Primitive))
            }
            b'N' => {
                self.pos += 1;
                Some(("double".to_string(), TypeKind::Primitive))
            }
            b'O' => {
                self.pos += 1;
                Some(("long double".to_string(), TypeKind::Primitive))
            }
            b'X' => {
                self.pos += 1;
                Some(("void".to_string(), TypeKind::Primitive))
            }

            // Fixed-size array prefix `Y` (dimensions + element type)
            b'Y' => {
                self.pos += 1;
                let ndims = self.parse_mangled_number().unwrap_or(1).max(0) as usize;
                let mut dims = Vec::new();
                for _ in 0..ndims.min(16) {
                    if let Some(d) = self.parse_mangled_number() {
                        dims.push(d);
                    }
                }
                let (elem, _) = self.parse_type()?;
                let mut out = elem;
                for d in dims {
                    out.push_str(&format!("[{d}]"));
                }
                Some((out, TypeKind::Unknown))
            }

            _ => None,
        }
    }

    fn skip_ptr_modifiers(&mut self) {
        // `E` = `__ptr64`, `F` = `__unaligned`, `I` = `__restrict`
        while matches!(self.peek(), Some(b'E' | b'F' | b'I')) {
            self.pos += 1;
        }
    }

    fn parse_pointer_or_ref_pointee(&mut self) -> Option<(String, TypeKind)> {
        self.skip_ptr_modifiers();
        let cv = match self.peek() {
            Some(b @ (b'A' | b'B' | b'C' | b'D')) => {
                self.pos += 1;
                self.parse_cv_storage(b)
            }
            _ => CvQuals::default(),
        };
        let (inner, kind) = self.parse_type()?;
        Some((format!("{}{inner}", cv.format_prefix()), kind))
    }

    fn parse_function_ptr(&mut self, ptr_cv: CvQuals) -> Option<String> {
        // Calling convention byte (`A` = __cdecl, `E` = __thiscall, `G` = __stdcall, `I` = __fastcall, ...)
        let _cc = self.bump()?;
        // Return type (note: `@` indicates no return type / ctor, otherwise normal type)
        let ret = if self.peek() == Some(b'@') {
            self.pos += 1;
            "void".to_string()
        } else {
            self.parse_type()?.0
        };
        let params = self.parse_param_list();
        Some(format!(
            "{ret} (*{})({})",
            ptr_cv.format_suffix().trim_start(),
            params.join(", ")
        ))
    }

    fn parse_param_list(&mut self) -> Vec<String> {
        let mut params = Vec::new();
        // `X` alone means `(void)` and terminates the list (followed by throw spec `Z`).
        if self.peek() == Some(b'X') {
            self.pos += 1;
            let _ = self.consume("Z");
            return params;
        }
        while let Some(b) = self.peek() {
            if b == b'@' {
                self.pos += 1;
                let _ = self.consume("Z");
                break;
            }
            if b == b'Z' {
                // Varargs `...`
                self.pos += 1;
                params.push("...".to_string());
                break;
            }
            let start = self.pos;
            if let Some((ty, kind)) = self.parse_type() {
                if kind != TypeKind::Primitive {
                    self.push_type_backref(&ty);
                }
                params.push(ty);
            } else {
                break;
            }
            if self.pos == start {
                break;
            }
        }
        params
    }

    /// Parse `V` (class), `U` (struct), `T` (union), or `W<0..7>` (enum) followed by qualified name.
    fn parse_tag_type(&mut self) -> Option<(String, TypeKind)> {
        let b = self.bump()?;
        let kind = match b {
            b'V' => TypeKind::Class,
            b'U' => TypeKind::Struct,
            b'T' => TypeKind::Union,
            b'W' => {
                // Underlying enum size digit (`0`..`7`, commonly `4` for 32-bit int).
                let _underlying = self.bump()?;
                TypeKind::Enum
            }
            _ => return None,
        };
        let name = self.parse_qualified_name()?;
        Some((name, kind))
    }

    /// Parse a `@`-terminated sequence of innermost-to-outermost MSVC scope/identifier components,
    /// returning `Outer::Inner::Leaf`.
    fn parse_qualified_name(&mut self) -> Option<String> {
        if self.depth >= MAX_PARSE_DEPTH {
            return None;
        }
        self.depth += 1;
        let result = self.parse_qualified_name_inner();
        self.depth -= 1;
        result
    }

    fn parse_qualified_name_inner(&mut self) -> Option<String> {
        let mut parts: Vec<String> = Vec::new();

        while let Some(b) = self.peek() {
            if b == b'@' {
                self.pos += 1;
                break;
            }
            let start = self.pos;
            if b.is_ascii_digit() {
                // Name backreference `0`..`9`
                let idx = (b - b'0') as usize;
                self.pos += 1;
                if let Some(prev) = self.name_backrefs.get(idx).cloned() {
                    parts.push(prev);
                } else {
                    parts.push(format!("?ref{idx}"));
                }
            } else if self.starts_with("?$") {
                // Template instantiation component (`?$Name@Args@`)
                let tmpl = self.parse_template_name()?;
                self.push_name_backref(&tmpl);
                parts.push(tmpl);
            } else if b == b'?' {
                // Special scope component: anonymous namespace (`?A0x...@`), numbered scope (`?1`), etc.
                let scope = self.parse_special_scope()?;
                if !scope.is_empty() {
                    parts.push(scope);
                }
            } else {
                // Plain identifier ending at `@`
                let ident = self.parse_plain_ident()?;
                self.push_name_backref(&ident);
                parts.push(ident);
            }
            if self.pos == start {
                break;
            }
        }

        if parts.is_empty() {
            return None;
        }
        parts.reverse();
        Some(parts.join("::"))
    }

    /// Parse a plain `@`-terminated identifier component.
    fn parse_plain_ident(&mut self) -> Option<String> {
        let start = self.pos;
        let bytes = self.input.as_bytes();
        while self.pos < bytes.len() && bytes[self.pos] != b'@' {
            self.pos += 1;
        }
        if self.pos == start {
            return None;
        }
        let ident = self.input[start..self.pos].to_string();
        if self.peek() == Some(b'@') {
            self.pos += 1;
        }
        Some(ident)
    }

    /// Parse a special `?`-prefixed scope (anonymous namespace `?A0x...`, numbered block `?1`,
    /// or function-local scope `??...`).
    fn parse_special_scope(&mut self) -> Option<String> {
        self.pos += 1; // consume '?'
        if self.starts_with("A0x") {
            // Anonymous namespace: `?A0x<hex>@`
            while let Some(b) = self.peek() {
                self.pos += 1;
                if b == b'@' {
                    break;
                }
            }
            return Some("(anonymous namespace)".to_string());
        }
        if self.peek() == Some(b'?') {
            // Nested symbol / local function scope (best-effort skip up to terminating `@`)
            let start = self.pos;
            while let Some(b) = self.peek() {
                self.pos += 1;
                if b == b'@' && self.peek() == Some(b'@') {
                    self.pos += 1;
                    break;
                }
            }
            let raw_local = &self.input[start..self.pos.min(self.input.len())];
            return Some(format!("`local:{raw_local}'"));
        }
        // Numbered local scope `?0`..`?9` or `?A@` -> decode number
        if let Some(num) = self.parse_mangled_number() {
            return Some(format!("`{num}'"));
        }
        // Fallback: consume until `@`
        let start = self.pos;
        while let Some(b) = self.peek() {
            self.pos += 1;
            if b == b'@' {
                break;
            }
        }
        Some(self.input[start..self.pos.saturating_sub(1)].to_string())
    }

    /// Parse an MSVC template component `?$Name@<template-args>@` using an isolated
    /// name-backreference table (seeded with `Name` at index 0, matching MSVC ABI rules).
    fn parse_template_name(&mut self) -> Option<String> {
        if self.depth >= MAX_PARSE_DEPTH {
            return None;
        }
        if !self.consume("?$") {
            return None;
        }

        // Save outer backreference tables: MSVC template instantiations use a fresh
        // backreference table whose entry 0 is the template's base name.
        let saved_name_backrefs = std::mem::take(&mut self.name_backrefs);
        let saved_type_backrefs = std::mem::take(&mut self.type_backrefs);
        self.depth += 1;

        let result = (|| {
            let base_name = self.parse_plain_ident()?;
            self.push_name_backref(&base_name);

            let mut args: Vec<String> = Vec::new();
            let mut closed = false;
            while let Some(b) = self.peek() {
                if b == b'@' {
                    self.pos += 1;
                    closed = true;
                    break;
                }
                let start = self.pos;
                if let Some(arg) = self.parse_template_arg() {
                    args.push(arg);
                } else {
                    break;
                }
                if self.pos == start {
                    break;
                }
            }
            if !closed {
                return None;
            }

            if args.is_empty() {
                Some(format!("{base_name}<>"))
            } else {
                Some(format!("{base_name}<{}>", args.join(", ")))
            }
        })();

        self.depth -= 1;
        self.name_backrefs = saved_name_backrefs;
        self.type_backrefs = saved_type_backrefs;
        result
    }

    /// Parse a single MSVC template argument (either a `$`-prefixed non-type argument or a type).
    fn parse_template_arg(&mut self) -> Option<String> {
        if self.peek() == Some(b'$') {
            if self.starts_with("$$") {
                // `$$Q`, `$$T`, `$$C`, etc. are type prefixes, not non-type template args.
                return self.parse_type().map(|(s, _)| s);
            }
            self.pos += 1; // consume '$'
            match self.bump()? {
                // `$0<num>` = integer constant template argument
                b'0' => {
                    let n = self.parse_mangled_number()?;
                    return Some(n.to_string());
                }
                // `$1<symbol>` / `$E<symbol>` = pointer/reference to global object/function
                b'1' | b'E' => {
                    let sym = self.parse_plain_ident()?;
                    return Some(format!("&{sym}"));
                }
                // `$H` / `$I` / `$J` = pointer-to-member constant (best-effort)
                b'H' | b'I' | b'J' => {
                    let n = self.parse_mangled_number().unwrap_or(0);
                    return Some(format!("{n}"));
                }
                // `$S` = empty parameter pack
                b'S' => return Some(String::new()),
                other => {
                    return Some(format!("${}", other as char));
                }
            }
        }
        self.parse_type().map(|(s, _)| s)
    }

    /// Parse an MSVC mangled signed integer:
    /// - Optional leading `?` negates the result.
    /// - Single ASCII digit `'0'..='9'` encodes `1..=10`.
    /// - Otherwise base-16 nibbles `'A'..='P'` (`A`=0 .. `P`=15) terminated by `'@'` (`A@` = 0).
    fn parse_mangled_number(&mut self) -> Option<i64> {
        let neg = self.consume("?");
        let b = self.peek()?;
        let val: i64 = if b.is_ascii_digit() {
            self.pos += 1;
            ((b - b'0') as i64) + 1
        } else {
            let mut acc: u64 = 0;
            let mut saw_any = false;
            while let Some(c) = self.peek() {
                if c == b'@' {
                    self.pos += 1;
                    break;
                }
                if (b'A'..=b'P').contains(&c) {
                    acc = acc.wrapping_shl(4) | ((c - b'A') as u64);
                    saw_any = true;
                    self.pos += 1;
                } else {
                    return None;
                }
            }
            if !saw_any {
                return None;
            }
            acc as i64
        };
        Some(if neg { val.wrapping_neg() } else { val })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demangles_basic_classes_structs_unions_enums_and_namespaces() {
        let d = demangle_rtti_type(".?AVDerived@@");
        assert_eq!(d.raw, ".?AVDerived@@");
        assert_eq!(d.name, "Derived");
        assert_eq!(d.kind, TypeKind::Class);

        let s = demangle_rtti_type(".?AUBaseA@@");
        assert_eq!(s.name, "BaseA");
        assert_eq!(s.kind, TypeKind::Struct);

        let u = demangle_rtti_type(".?ATPacketPayload@@");
        assert_eq!(u.name, "PacketPayload");
        assert_eq!(u.kind, TypeKind::Union);

        let e = demangle_rtti_type(".?AW4Color@Graphics@Engine@@");
        assert_eq!(e.name, "Engine::Graphics::Color");
        assert_eq!(e.kind, TypeKind::Enum);

        assert_eq!(demangle_rtti_name(".?AVFoo@Bar@Baz@@"), "Baz::Bar::Foo");
        assert_eq!(
            demangle_rtti_name(".?AUAnon@?A0xDC34F783@@"),
            "(anonymous namespace)::Anon"
        );
    }

    #[test]
    fn demangles_templates_non_type_args_and_backrefs() {
        assert_eq!(
            demangle_rtti_name(".?AV?$vector@HV?$allocator@H@std@@@std@@"),
            "std::vector<int, std::allocator<int>>"
        );
        assert_eq!(demangle_rtti_name(".?AU?$Arr@H$0A@@@"), "Arr<int, 0>");
        assert_eq!(demangle_rtti_name(".?AU?$Arr@H$00@@"), "Arr<int, 1>");
        assert_eq!(demangle_rtti_name(".?AU?$Arr@H$03@@"), "Arr<int, 4>");
        assert_eq!(demangle_rtti_name(".?AU?$Arr@H$0BA@@@"), "Arr<int, 16>");
        assert_eq!(demangle_rtti_name(".?AU?$Arr@H$0?0@@"), "Arr<int, -1>");
        assert_eq!(
            demangle_rtti_name(".?AV?$Pair@UFoo@@U1@@NS@@"),
            "NS::Pair<Foo, Foo>"
        );
        assert_eq!(
            demangle_rtti_name(".?AV?$Pair@VNested@Inner@Outer@@V123@@NS@@"),
            "NS::Pair<Outer::Inner::Nested, Outer::Inner::Nested>"
        );
        assert_eq!(
            demangle_rtti_name(".?AU?$Inner@UBar@@@?$Outer@UBar@@@@"),
            "Outer<Bar>::Inner<Bar>"
        );
    }

    #[test]
    fn demangles_pointers_references_cv_and_fn_ptrs() {
        assert_eq!(
            demangle_rtti_name(".?AV?$Pair@PEAHPEBD@NS@@"),
            "NS::Pair<int*, const char*>"
        );
        assert_eq!(
            demangle_rtti_name(".?AU?$Pair@AEAH$$QEBH@@"),
            "Pair<int&, const int&&>"
        );
        assert_eq!(
            demangle_rtti_name(".?AU?$Pair@P6AHN@ZPEAX@@"),
            "Pair<int (*)(double), void*>"
        );

        let ptr = demangle_rtti_type(".?PEBVDerived@@");
        assert_eq!(ptr.name, "const Derived*");
        assert_eq!(ptr.kind, TypeKind::Pointer);

        let r = demangle_rtti_type(".?AEAVDerived@@");
        assert_eq!(r.name, "Derived&");
        assert_eq!(r.kind, TypeKind::Reference);

        let c = demangle_rtti_type(".?BVDerived@@");
        assert_eq!(c.name, "const Derived");
        assert_eq!(c.kind, TypeKind::Class);
    }

    #[test]
    fn gracefully_handles_malformed_or_non_rtti_names() {
        assert_eq!(demangle_rtti_name("not_rtti"), "not_rtti");
        assert_eq!(demangle_rtti_name(".?"), ".?");
        assert_eq!(demangle_rtti_name(".?AV"), ".?AV");
        assert_eq!(demangle_rtti_name(".?AV?$Broken@"), ".?AV?$Broken@");
    }
}
