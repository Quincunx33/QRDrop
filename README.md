# QRDrop

<p align="center">
  <strong>Offline File Transfer Through QR Codes</strong>
</p>

<p align="center">
  <a href="https://qrdrop-esb.pages.dev/">Live Demo</a> ·
  <a href="https://github.com/Quincunx33/QRDrop">GitHub Repository</a>
</p>

---

## About

QRDrop is a browser-based, local-first file transfer tool that converts files into QR code sequences. It is designed for offline workflows without cloud storage, server-side accounts, or a database.

## Features

- **QR file transfer** — encode files into QR code sequences and reconstruct them on another device.
- **Offline-first processing** — file preparation, QR generation, scanning, and reconstruction run in the browser.
- **Local storage** — uses IndexedDB and OPFS for browser-local persistence.
- **Large-file pipeline** — chunked processing and ZIP64 archive support.
- **Error recovery** — Reed-Solomon parity support for recovering missing QR shards.
- **Rust + WebAssembly** — performance-critical processing powered by Rust/WASM.
- **Image steganography** — hide and extract files inside supported cover images.

## Tech Stack

| Technology | Purpose |
|---|---|
| Vanilla JavaScript | Browser interface and orchestration |
| Rust + WebAssembly | Core processing |
| Web Workers | Background processing |
| IndexedDB + OPFS | Local storage |
| ZIP64 | Archive handling |
| QR Codes | File transfer |

## Getting Started

Clone the repository and install dependencies:

```bash
git clone https://github.com/Quincunx33/QRDrop.git
cd QRDrop
npm install
npm run dev
```

Open the local URL shown in your terminal.

## How to Use

1. Open [QRDrop](https://qrdrop-esb.pages.dev/).
2. Select the file you want to transfer.
3. Generate the QR code sequence.
4. Export or display the generated QR images.
5. Scan or import the QR images on the receiving device.
6. Reconstruct the original file.

## Storage & Privacy

QRDrop uses browser-local storage through IndexedDB and OPFS. Data is tied to the browser and website origin; it is not automatically synchronized between devices. To transfer files between devices, export the QR images or archive and move them through your preferred method.

---

<p align="center">
  Made by <a href="https://github.com/Quincunx33">Quincunx33</a>
</p>
