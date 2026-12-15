# hunt-file-processing — Pattern Library

> Patterns and verifiable public examples behind `hunt-file-processing`, distilled from HackerOne reports in the knowledge base on media conversion, document rendering, archive extraction and spreadsheet export. Targets are genericized. More with `cbh kb search "<tool> upload" --kind report`.

`hunt-file-upload` asks whether the attacker can store a dangerous file. This library asks what happens when the **server processes** a benign-looking file: converters, thumbnailers, metadata strippers, PDF renderers, archive extractors and importers run native code and fetch URLs on input the attacker controls. The paid reports here are RCE, SSRF to metadata and local file read.

## Cited Public Examples

### Image toolchains: ImageMagick, GraphicsMagick, ExifTool, Ghostscript
- **Source:** RCE when removing metadata with ExifTool through a crafted DjVu file (<https://hackerone.com/reports/1154542>, $20,000); RCE through ImageTragick (<https://hackerone.com/reports/402362>, <https://hackerone.com/reports/135072>, <https://hackerone.com/reports/365271>); command-line argument injection into `gm convert` (<https://hackerone.com/reports/212696>); an image preview of a different format invoking ImageMagick (<https://hackerone.com/reports/1261413>); a missing transformation check in an image-variant processor (<https://hackerone.com/reports/3553340>); memory disclosure from a GIF coder (<https://hackerone.com/reports/302885>).
- **Pattern shape:** The server picks the decoder from file **content**, not extension — a `.jpg` that is really PostScript, MVG, SVG or DjVu reaches Ghostscript, delegates or Perl evaluators.
- **Key trick:** Upload polyglots with an image extension and a different magic header; use out-of-band callbacks (DNS) to detect execution instead of destructive payloads.

### Video converters: FFmpeg HLS and concat
- **Source:** SSRF and local file read via FFmpeg HLS playlist processing in video upload (<https://hackerone.com/reports/1062888>, <https://hackerone.com/reports/237381>, <https://hackerone.com/reports/487008>); SSRF and local file read in a video-to-GIF converter (<https://hackerone.com/reports/115857>).
- **Pattern shape:** A file with an `.avi`/`.mp4` extension contains an HLS playlist (`#EXTM3U`) whose segments are `file://` or `http://` URLs; FFmpeg fetches them and renders the content into the output video frames.
- **Key trick:** Upload a playlist that concatenates `file:///etc/passwd` into a frame; read the result in the transcoded output.

### HTML/Office to PDF and thumbnails
- **Source:** SSRF in a PDF generator reaching internal services (<https://hackerone.com/reports/1628209>, $4,000); SSRF through an expense report PDF (<https://hackerone.com/reports/885975>); SSRF via Office file thumbnails (<https://hackerone.com/reports/671935>, $4,000).
- **Pattern shape:** Headless browsers, wkhtmltopdf and office converters fetch every URL in the document — `<iframe>`, `<img>`, CSS, linked OLE objects — from inside the network.
- **Key trick:** Inject `<iframe src="http://169.254.169.254/latest/meta-data/">` or `<script>` that reads `file:///` into any user content that ends up in a generated PDF (invoices, reports, exports).

### SVG and XML-based formats
- **Source:** XXE through SVG upload leading to SSRF (<https://hackerone.com/reports/897244>); SVG upload leading to XML injection (<https://hackerone.com/reports/845832>); blind SSRF in an emblem editor (<https://hackerone.com/reports/265050>); SSRF in a logo maker (<https://hackerone.com/reports/409701>); blind XXE through an avatar upload (<https://hackerone.com/reports/277341>); XXE in file upload features (<https://hackerone.com/reports/105434>, <https://hackerone.com/reports/105787>).
- **Pattern shape:** SVG, DOCX, XLSX, ODT and GPX are XML; parsers resolve external entities and `xlink:href` references while rasterizing or importing (`hunt-xxe`).

### Diagram and markup renderers
- **Source:** arbitrary file read and write through a diagram rendering service (<https://hackerone.com/reports/1098793>, $5,600).
- **Pattern shape:** PlantUML, Kroki, Graphviz, LaTeX and AsciiDoc renderers support includes and shell-outs; enabling a renderer for user content exposes them.

### Archive extraction: Zip Slip and symlinks
- **Source:** Zip Slip in a code library (<https://hackerone.com/reports/1572496>); arbitrary file write through symlink validation during package extraction (<https://hackerone.com/reports/492512>, <https://hackerone.com/reports/473811>); arbitrary file overwrite in a tar library (<https://hackerone.com/reports/344595>); file writes through symlinks and tar transforms (<https://hackerone.com/reports/730239>); path traversal in a backup stream extractor (<https://hackerone.com/reports/3678395>); arbitrary file read via a bulk import pipeline (<https://hackerone.com/reports/1439593>); local file read restoring from a backup with symlinks (<https://hackerone.com/reports/213558>).
- **Pattern shape:** Entries named `../../x` or symlinks pointing outside the extraction directory are followed during import, restore and package install.
- **Key trick:** Build archives with a traversal entry and a symlink to `/etc/passwd`; import them through every import/restore/theme/plugin upload feature.

### Spreadsheet export: formula injection
- **Source:** CSV injection in exports (<https://hackerone.com/reports/127032>, <https://hackerone.com/reports/111192>).
- **Pattern shape:** Cells beginning with `=`, `+`, `-`, `@` become formulas when an admin opens the export. Many programs rate this low or out of scope; report it only with a realistic victim and a working payload in a current spreadsheet program.
