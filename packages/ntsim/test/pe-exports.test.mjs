import { test } from "node:test";
import assert from "node:assert/strict";

import { PeBuilder } from "../src/pebuilder.mjs";
import { parsePe, rvaToOffset } from "../src/pe.mjs";

const u16 = (bytes, at) => bytes[at] | (bytes[at + 1] << 8);
const u32 = (bytes, at) => (bytes[at] | (bytes[at + 1] << 8) | (bytes[at + 2] << 16) | (bytes[at + 3] << 24)) >>> 0;
const cstr = (bytes, at) => {
  let end = at;
  while (end < bytes.length && bytes[end] !== 0) end++;
  return String.fromCharCode(...bytes.subarray(at, end));
};

function readExports(image) {
  const pe = parsePe(image);
  const dir = pe.dirs[0];
  assert.ok(dir.rva > 0, "export directory present");
  const at = rvaToOffset(pe, dir.rva);
  const base = u32(image, at + 16);
  const count = u32(image, at + 20);
  const named = u32(image, at + 24);
  const functionsAt = rvaToOffset(pe, u32(image, at + 28));
  const namesAt = rvaToOffset(pe, u32(image, at + 32));
  const ordinalsAt = rvaToOffset(pe, u32(image, at + 36));

  const entries = [];
  for (let i = 0; i < named; i++) {
    const name = cstr(image, rvaToOffset(pe, u32(image, namesAt + i * 4)));
    const index = u16(image, ordinalsAt + i * 2);
    const rva = u32(image, functionsAt + index * 4);
    const forwarder = rva >= dir.rva && rva < dir.rva + dir.size
      ? cstr(image, rvaToOffset(pe, rva))
      : null;
    entries.push({ name, ordinal: base + index, rva, forwarder });
  }

  const anonymous = [];
  for (let i = 0; i < count; i++) {
    if (entries.some((entry) => entry.ordinal === base + i)) continue;
    const rva = u32(image, functionsAt + i * 4);
    if (rva !== 0) anonymous.push({ ordinal: base + i, rva });
  }

  return {
    moduleName: cstr(image, rvaToOffset(pe, u32(image, at + 12))),
    base,
    count,
    entries: entries.sort((left, right) => left.ordinal - right.ordinal),
    anonymous,
  };
}

const textRvaOf = (image) => parsePe(image).sections.find((section) => section.name === ".text").rva;

test("setDll marks the image and names the export module", () => {
  const image = new PeBuilder()
    .setDll("fixture.dll")
    .addSection(".text", new Uint8Array(0x10))
    .addExports([{ name: "Answer", section: ".text", offset: 0 }])
    .build(0).image;

  const pe = parsePe(image);
  assert.equal(pe.characteristics & 0x2000, 0x2000);
  assert.equal(readExports(image).moduleName, "fixture.dll");
});

test("a plain image keeps the executable characteristic", () => {
  const image = new PeBuilder().addSection(".text", new Uint8Array(0x10)).build(0x1000).image;
  assert.equal(parsePe(image).characteristics & 0x2000, 0);
});

test("named exports resolve to their section offsets", () => {
  const image = new PeBuilder()
    .setDll()
    .addSection(".text", new Uint8Array(0x40))
    .addExports([
      { name: "Answer", section: ".text", offset: 0x10 },
      { name: "OrdinalSeven", ordinal: 7, section: ".text", offset: 0x20 },
    ])
    .build(0).image;

  const textRva = textRvaOf(image);
  const exports = readExports(image);
  assert.equal(exports.base, 1);
  assert.equal(exports.count, 7);
  assert.deepEqual(exports.entries.map((entry) => entry.name), ["Answer", "OrdinalSeven"]);
  assert.deepEqual(exports.entries.map((entry) => entry.ordinal), [1, 7]);
  assert.equal(exports.entries[0].rva, textRva + 0x10);
  assert.equal(exports.entries[1].rva, textRva + 0x20);
  assert.equal(exports.anonymous.length, 0);
});

test("forwarder exports carry a string that stays inside the directory", () => {
  const image = new PeBuilder()
    .setDll()
    .addSection(".text", new Uint8Array(0x40))
    .addExports([
      { name: "Local", section: ".text", offset: 0 },
      { name: "Forwarded", forwarder: "KERNEL32.Sleep" },
    ])
    .build(0).image;

  const exports = readExports(image);
  assert.equal(exports.entries.find((entry) => entry.name === "Forwarded").forwarder, "KERNEL32.Sleep");
  assert.equal(exports.entries.find((entry) => entry.name === "Local").forwarder, null);
});

test("imports and exports share one .rdata without overlapping", () => {
  const image = new PeBuilder()
    .setDll()
    .addSection(".text", new Uint8Array(0x40))
    .addImports([{ dll: "KERNEL32.dll", funcs: ["Sleep"] }])
    .addExports([{ name: "Answer", section: ".text", offset: 0 }])
    .build(0).image;

  const pe = parsePe(image);
  const exportDir = pe.dirs[0];
  const importDir = pe.dirs[1];
  assert.ok(exportDir.size > 0);
  assert.ok(importDir.rva >= exportDir.rva + exportDir.size);
  assert.equal(readExports(image).entries[0].name, "Answer");
  assert.equal(pe.sections.filter((section) => section.name === ".rdata").length, 1);
});
