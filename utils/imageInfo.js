import fs from "node:fs";

// Reads an image's width and height from its header, without loading the file or using an image
// library, so a tiny file that claims a huge size can be rejected.

// First bytes of a file.
export function readFileHead(path, length = 32) {
  const fd = fs.openSync(path, "r");
  try {
    const buffer = Buffer.alloc(length);
    const read = fs.readSync(fd, buffer, 0, length, 0);
    return buffer.subarray(0, read);
  } finally {
    fs.closeSync(fd);
  }
}

// JPEG: step through the segments until the start-of-frame one, which holds the size (at most
// 200 segments).
function jpegDimensions(fd, size) {
  let pos = 2;
  const header = Buffer.alloc(9);
  for (let i = 0; i < 200 && pos + 4 <= size; i++) {
    if (fs.readSync(fd, header, 0, 9, pos) < 4) return null;
    if (header[0] !== 0xff) return null;
    const marker = header[1];
    if (marker === 0xff) { pos += 1; continue; }                       // fill byte
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) { pos += 2; continue; } // no length
    if (marker === 0xd9 || marker === 0xda) return null;               // end / scan: no frame header seen
    const isFrame = marker >= 0xc0 && marker <= 0xcf && ![0xc4, 0xc8, 0xcc].includes(marker);
    if (isFrame) return { width: header.readUInt16BE(7), height: header.readUInt16BE(5) };
    const length = header.readUInt16BE(2);
    if (length < 2) return null;
    pos += 2 + length;
  }
  return null;
}

// type is what detectImageType returns. Gives { width, height }, or null if the header is bad.
export function imageDimensions(path, type) {
  const fd = fs.openSync(path, "r");
  try {
    const size = fs.fstatSync(fd).size;
    const head = Buffer.alloc(32);
    const read = fs.readSync(fd, head, 0, 32, 0);

    if (type === "image/png") {
      if (read < 24) return null;
      return { width: head.readUInt32BE(16), height: head.readUInt32BE(20) };
    }
    if (type === "image/gif") {
      if (read < 10) return null;
      return { width: head.readUInt16LE(6), height: head.readUInt16LE(8) };
    }
    if (type === "image/webp") {
      if (read < 30) return null;
      const chunk = head.subarray(12, 16).toString("ascii");
      if (chunk === "VP8 ") {                                  // lossy
        if (head[23] !== 0x9d || head[24] !== 0x01 || head[25] !== 0x2a) return null;
        return { width: head.readUInt16LE(26) & 0x3fff, height: head.readUInt16LE(28) & 0x3fff };
      }
      if (chunk === "VP8L") {                                  // lossless
        if (head[20] !== 0x2f) return null;
        const bits = head.readUInt32LE(21);
        return { width: (bits & 0x3fff) + 1, height: ((bits >>> 14) & 0x3fff) + 1 };
      }
      if (chunk === "VP8X") {                                  // extended
        return {
          width: 1 + (head[24] | (head[25] << 8) | (head[26] << 16)),
          height: 1 + (head[27] | (head[28] << 8) | (head[29] << 16)),
        };
      }
      return null;
    }
    if (type === "image/jpeg") return jpegDimensions(fd, size);
    return null;
  } finally {
    fs.closeSync(fd);
  }
}

// True if the size is present and within the limits.
export function dimensionsAllowed(size, { maxImageSide, maxImagePixels }) {
  return Boolean(
    size &&
    size.width >= 1 && size.height >= 1 &&
    size.width <= maxImageSide && size.height <= maxImageSide &&
    size.width * size.height <= maxImagePixels
  );
}
