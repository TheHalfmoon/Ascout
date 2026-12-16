export type ScipInputFormatSelectorV2 = "scip_protobuf_v1" | "syag_json_v1";

export interface ScipRelationshipV2 {
  readonly symbol: string;
  readonly is_reference: boolean;
  readonly is_implementation: boolean;
  readonly is_type_definition: boolean;
  readonly is_definition: boolean;
}

export interface ScipSymbolInfoV2 {
  readonly symbol: string;
  readonly documentation: readonly string[];
  readonly relationships: readonly ScipRelationshipV2[];
}

export interface ScipOccurrenceV2 {
  readonly range: readonly number[];
  readonly symbol: string;
  readonly symbol_roles: number;
}

export interface ScipDocumentV2 {
  readonly relative_path: string;
  readonly language: string;
  readonly occurrences: readonly ScipOccurrenceV2[];
  readonly symbols: readonly ScipSymbolInfoV2[];
}

export interface ParsedScipIndexV2 {
  readonly format: "scip_protobuf_v1";
  readonly completeness: "complete" | "partial";
  readonly protocol_version: number;
  readonly tool_name: string;
  readonly tool_version: string;
  readonly project_root: string;
  readonly documents: readonly ScipDocumentV2[];
  readonly external_symbols: readonly ScipSymbolInfoV2[];
  readonly unknown_fields_seen: number;
  readonly unknown_roles_seen: number;
}

export interface ParsedSyagJsonIndexV2 {
  readonly format: "syag_json_v1";
  readonly head_sha: string;
  readonly documents: readonly { readonly relative_path: string; readonly symbols: readonly string[] }[];
}

const MAX_DEFAULT_SCIP_BYTES = 8 * 1024 * 1024;
const KNOWN_ROLE_MASK = 0b111111; // bits 0..5 defined by official scip.proto SymbolRole

function readVarint64(buf: Uint8Array, state: { offset: number }, end: number): bigint {
  let result = 0n;
  let shift = 0n;
  for (let i = 0; i < 10; i += 1) {
    if (state.offset >= end) {
      throw new Error("TRUNCATED_PROTOBUF_VARINT");
    }
    const byte = BigInt(buf[state.offset++]!);
    result |= (byte & 0x7fn) << shift;
    if ((byte & 0x80n) === 0n) {
      return result;
    }
    shift += 7n;
  }
  throw new Error("MALFORMED_PROTOBUF_VARINT");
}

function readVarint(buf: Uint8Array, state: { offset: number }, end: number): number {
  return Number(BigInt.asUintN(32, readVarint64(buf, state, end)));
}

function readBytesSlice(buf: Uint8Array, state: { offset: number }, end: number): { readonly start: number; readonly end: number } {
  const len = readVarint(buf, state, end);
  if (state.offset + len > end) {
    throw new Error("TRUNCATED_PROTOBUF_LENGTH_DELIMITED");
  }
  const start = state.offset;
  state.offset += len;
  return { start, end: start + len };
}

function skipField(buf: Uint8Array, wireType: number, state: { offset: number }, end: number): void {
  if (wireType === 0) {
    readVarint64(buf, state, end);
  } else if (wireType === 1) {
    if (state.offset + 8 > end) throw new Error("TRUNCATED_PROTOBUF_64BIT");
    state.offset += 8;
  } else if (wireType === 2) {
    readBytesSlice(buf, state, end);
  } else if (wireType === 5) {
    if (state.offset + 4 > end) throw new Error("TRUNCATED_PROTOBUF_32BIT");
    state.offset += 4;
  } else {
    throw new Error(`UNSUPPORTED_PROTOBUF_WIRE_TYPE:${wireType}`);
  }
}

function decodeUtf8(buf: Uint8Array, start: number, end: number): string {
  return Buffer.from(buf.subarray(start, end)).toString("utf8");
}

function parseRelationship(buf: Uint8Array, start: number, end: number): { rel: ScipRelationshipV2; unknownFields: number } {
  const state = { offset: start };
  let symbol = "";
  let isRef = false;
  let isImpl = false;
  let isTypeDef = false;
  let isDef = false;
  let unknownFields = 0;

  while (state.offset < end) {
    const tag = readVarint(buf, state, end);
    const field = tag >>> 3;
    const wire = tag & 0x07;
    if (field === 1 && wire === 2) {
      const s = readBytesSlice(buf, state, end);
      symbol = decodeUtf8(buf, s.start, s.end);
    } else if (field === 2 && wire === 0) {
      isRef = readVarint(buf, state, end) !== 0;
    } else if (field === 3 && wire === 0) {
      isImpl = readVarint(buf, state, end) !== 0;
    } else if (field === 4 && wire === 0) {
      isTypeDef = readVarint(buf, state, end) !== 0;
    } else if (field === 5 && wire === 0) {
      isDef = readVarint(buf, state, end) !== 0;
    } else {
      unknownFields += 1;
      skipField(buf, wire, state, end);
    }
  }
  return {
    rel: {
      symbol,
      is_reference: isRef,
      is_implementation: isImpl,
      is_type_definition: isTypeDef,
      is_definition: isDef,
    },
    unknownFields,
  };
}

function parseSymbolInfo(buf: Uint8Array, start: number, end: number): { sym: ScipSymbolInfoV2; unknownFields: number } {
  const state = { offset: start };
  let symbol = "";
  const docs: string[] = [];
  const relationships: ScipRelationshipV2[] = [];
  let unknownFields = 0;

  while (state.offset < end) {
    const tag = readVarint(buf, state, end);
    const field = tag >>> 3;
    const wire = tag & 0x07;
    if (field === 1 && wire === 2) {
      const s = readBytesSlice(buf, state, end);
      symbol = decodeUtf8(buf, s.start, s.end);
    } else if (field === 3 && wire === 2) {
      const s = readBytesSlice(buf, state, end);
      docs.push(decodeUtf8(buf, s.start, s.end));
    } else if (field === 4 && wire === 2) {
      const s = readBytesSlice(buf, state, end);
      const parsed = parseRelationship(buf, s.start, s.end);
      relationships.push(parsed.rel);
      unknownFields += parsed.unknownFields;
    } else {
      unknownFields += 1;
      skipField(buf, wire, state, end);
    }
  }
  return { sym: { symbol, documentation: docs, relationships }, unknownFields };
}

function parseOccurrence(buf: Uint8Array, start: number, end: number): {
  occ: ScipOccurrenceV2;
  unknownFields: number;
  unknownRoles: number;
} {
  const state = { offset: start };
  const range: number[] = [];
  let symbol = "";
  let symbolRoles = 0;
  let unknownFields = 0;

  while (state.offset < end) {
    const tag = readVarint(buf, state, end);
    const field = tag >>> 3;
    const wire = tag & 0x07;
    if (field === 1 && wire === 2) {
      const packed = readBytesSlice(buf, state, end);
      const pState = { offset: packed.start };
      while (pState.offset < packed.end) {
        range.push(Number(BigInt.asIntN(32, readVarint64(buf, pState, packed.end))));
      }
    } else if (field === 1 && wire === 0) {
      range.push(Number(BigInt.asIntN(32, readVarint64(buf, state, end))));
    } else if (field === 2 && wire === 2) {
      const s = readBytesSlice(buf, state, end);
      symbol = decodeUtf8(buf, s.start, s.end);
    } else if (field === 3 && wire === 0) {
      symbolRoles = readVarint(buf, state, end);
    } else {
      unknownFields += 1;
      skipField(buf, wire, state, end);
    }
  }

  if (range.length !== 3 && range.length !== 4) {
    throw new Error(`INVALID_SCIP_RANGE_LENGTH:${range.length}`);
  }
  if (range.some((v) => v < 0)) {
    throw new Error("NEGATIVE_SCIP_RANGE_COORDINATE");
  }
  if (range.length === 4 && (range[2]! < range[0]! || (range[2]! === range[0]! && range[3]! < range[1]!))) {
    throw new Error("INVERTED_SCIP_RANGE");
  }
  if (range.length === 3 && range[2]! < range[1]!) {
    throw new Error("INVERTED_SCIP_RANGE");
  }

  const unknownRoles = (symbolRoles & ~KNOWN_ROLE_MASK) !== 0 ? 1 : 0;
  return {
    occ: { range, symbol, symbol_roles: symbolRoles },
    unknownFields,
    unknownRoles,
  };
}

function isValidRelativeRepoPath(relativePath: string): boolean {
  return (
    relativePath.length > 0 &&
    !relativePath.startsWith("/") &&
    !relativePath.includes("\\") &&
    !/^[A-Za-z]:/u.test(relativePath) &&
    !relativePath.split("/").includes("..")
  );
}

function parseDocument(buf: Uint8Array, start: number, end: number): {
  doc: ScipDocumentV2;
  unknownFields: number;
  unknownRoles: number;
} {
  const state = { offset: start };
  let relativePath = "";
  let language = "";
  const occurrences: ScipOccurrenceV2[] = [];
  const symbols: ScipSymbolInfoV2[] = [];
  let unknownFields = 0;
  let unknownRoles = 0;

  while (state.offset < end) {
    const tag = readVarint(buf, state, end);
    const field = tag >>> 3;
    const wire = tag & 0x07;
    if (field === 1 && wire === 2) {
      const s = readBytesSlice(buf, state, end);
      relativePath = decodeUtf8(buf, s.start, s.end);
    } else if (field === 2 && wire === 2) {
      const s = readBytesSlice(buf, state, end);
      const parsed = parseOccurrence(buf, s.start, s.end);
      occurrences.push(parsed.occ);
      unknownFields += parsed.unknownFields;
      unknownRoles += parsed.unknownRoles;
    } else if (field === 3 && wire === 2) {
      const s = readBytesSlice(buf, state, end);
      const parsed = parseSymbolInfo(buf, s.start, s.end);
      symbols.push(parsed.sym);
      unknownFields += parsed.unknownFields;
    } else if (field === 4 && wire === 2) {
      const s = readBytesSlice(buf, state, end);
      language = decodeUtf8(buf, s.start, s.end);
    } else {
      unknownFields += 1;
      skipField(buf, wire, state, end);
    }
  }

  if (!isValidRelativeRepoPath(relativePath)) {
    throw new Error(`INVALID_SCIP_DOCUMENT_PATH:${relativePath}`);
  }

  return {
    doc: { relative_path: relativePath, language, occurrences, symbols },
    unknownFields,
    unknownRoles,
  };
}

function parseMetadata(buf: Uint8Array, start: number, end: number): {
  version: number;
  toolName: string;
  toolVersion: string;
  projectRoot: string;
  unknownFields: number;
} {
  const state = { offset: start };
  let version = 0;
  let toolName = "";
  let toolVersion = "";
  let projectRoot = "";
  let unknownFields = 0;

  while (state.offset < end) {
    const tag = readVarint(buf, state, end);
    const field = tag >>> 3;
    const wire = tag & 0x07;
    if (field === 1 && wire === 0) {
      version = readVarint(buf, state, end);
    } else if (field === 2 && wire === 2) {
      const toolSlice = readBytesSlice(buf, state, end);
      const tState = { offset: toolSlice.start };
      while (tState.offset < toolSlice.end) {
        const tTag = readVarint(buf, tState, toolSlice.end);
        const tField = tTag >>> 3;
        const tWire = tTag & 0x07;
        if (tField === 1 && tWire === 2) {
          const s = readBytesSlice(buf, tState, toolSlice.end);
          toolName = decodeUtf8(buf, s.start, s.end);
        } else if (tField === 2 && tWire === 2) {
          const s = readBytesSlice(buf, tState, toolSlice.end);
          toolVersion = decodeUtf8(buf, s.start, s.end);
        } else {
          unknownFields += 1;
          skipField(buf, tWire, tState, toolSlice.end);
        }
      }
    } else if (field === 3 && wire === 2) {
      const s = readBytesSlice(buf, state, end);
      projectRoot = decodeUtf8(buf, s.start, s.end);
    } else if (field === 4 && wire === 0) {
      readVarint(buf, state, end); // text_document_encoding (UTF8/UTF16/UTF32)
    } else {
      unknownFields += 1;
      skipField(buf, wire, state, end);
    }
  }
  return { version, toolName, toolVersion, projectRoot, unknownFields };
}

/**
 * Parses official SCIP binary protobuf payloads OR explicit `syag_json_v1` snapshots under strict
 * format selection so simplified Syag JSON can never silently pose as official SCIP.
 */
export function parseScipOrSyagIndexV2(
  payload: Uint8Array | string,
  selector: ScipInputFormatSelectorV2,
  options: {
    readonly expected_project_root?: string;
    readonly max_bytes?: number;
  } = {},
): ParsedScipIndexV2 | ParsedSyagJsonIndexV2 {
  const maxBytes = options.max_bytes ?? MAX_DEFAULT_SCIP_BYTES;
  const rawBytes = typeof payload === "string" ? Buffer.from(payload, "utf8") : payload;
  if (rawBytes.byteLength > maxBytes) {
    throw new Error(`SCIP_PAYLOAD_TOO_LARGE:${rawBytes.byteLength}>${maxBytes}`);
  }

  if (selector === "syag_json_v1") {
    if (typeof payload !== "string") {
      throw new Error("FORMAT_SELECTOR_MISMATCH:syag_json_v1 requires UTF-8 JSON text");
    }
    let parsed: Partial<ParsedSyagJsonIndexV2> | null;
    try {
      parsed = JSON.parse(payload) as Partial<ParsedSyagJsonIndexV2> | null;
    } catch {
      throw new Error("INVALID_SYAG_JSON_INDEX");
    }
    if (
      parsed === null ||
      typeof parsed !== "object" ||
      typeof parsed.head_sha !== "string" ||
      parsed.head_sha.trim().length === 0 ||
      !Array.isArray(parsed.documents)
    ) {
      throw new Error("INVALID_SYAG_JSON_INDEX");
    }
    for (const doc of parsed.documents) {
      if (
        typeof doc !== "object" ||
        doc === null ||
        typeof doc.relative_path !== "string" ||
        !isValidRelativeRepoPath(doc.relative_path) ||
        !Array.isArray(doc.symbols) ||
        doc.symbols.some((s: unknown) => typeof s !== "string")
      ) {
        throw new Error("INVALID_SYAG_DOCUMENT_ENTRY");
      }
    }
    return {
      format: "syag_json_v1",
      head_sha: parsed.head_sha,
      documents: parsed.documents,
    };
  }

  if (typeof payload === "string") {
    throw new Error("FORMAT_SELECTOR_MISMATCH:scip_protobuf_v1 rejects plain JSON/string input");
  }

  const state = { offset: 0 };
  let hasMetadata = false;
  let version = -1;
  let toolName = "";
  let toolVersion = "";
  let projectRoot = "";
  const documents: ScipDocumentV2[] = [];
  const externalSymbols: ScipSymbolInfoV2[] = [];
  let unknownFields = 0;
  let unknownRoles = 0;

  while (state.offset < rawBytes.byteLength) {
    const tag = readVarint(rawBytes, state, rawBytes.byteLength);
    const field = tag >>> 3;
    const wire = tag & 0x07;
    if (field === 1 && wire === 2) {
      hasMetadata = true;
      const s = readBytesSlice(rawBytes, state, rawBytes.byteLength);
      const meta = parseMetadata(rawBytes, s.start, s.end);
      version = meta.version;
      toolName = meta.toolName;
      toolVersion = meta.toolVersion;
      projectRoot = meta.projectRoot;
      unknownFields += meta.unknownFields;
    } else if (field === 2 && wire === 2) {
      const s = readBytesSlice(rawBytes, state, rawBytes.byteLength);
      const parsed = parseDocument(rawBytes, s.start, s.end);
      documents.push(parsed.doc);
      unknownFields += parsed.unknownFields;
      unknownRoles += parsed.unknownRoles;
    } else if (field === 3 && wire === 2) {
      const s = readBytesSlice(rawBytes, state, rawBytes.byteLength);
      const parsed = parseSymbolInfo(rawBytes, s.start, s.end);
      externalSymbols.push(parsed.sym);
      unknownFields += parsed.unknownFields;
    } else {
      unknownFields += 1;
      skipField(rawBytes, wire, state, rawBytes.byteLength);
    }
  }

  if (!hasMetadata || toolName.trim().length === 0 || projectRoot.trim().length === 0) {
    throw new Error("MISSING_SCIP_METADATA_OR_PRODUCER");
  }
  if (version !== 0) {
    throw new Error(`UNSUPPORTED_SCIP_PROTOCOL_VERSION:${version}`);
  }
  if (options.expected_project_root !== undefined && projectRoot !== options.expected_project_root) {
    throw new Error(`SCIP_PROJECT_ROOT_MISMATCH:${projectRoot}`);
  }

  return {
    format: "scip_protobuf_v1",
    completeness: unknownFields > 0 || unknownRoles > 0 ? "partial" : "complete",
    protocol_version: version,
    tool_name: toolName,
    tool_version: toolVersion,
    project_root: projectRoot,
    documents,
    external_symbols: externalSymbols,
    unknown_fields_seen: unknownFields,
    unknown_roles_seen: unknownRoles,
  };
}
