<p align="center">
  <img src="assets/logo.svg" alt="pdf-sanitizer logo" width="96">
</p>

<h1 align="center">pdf-sanitizer</h1>

<p align="center">Turn a PDF or ebook you don't trust into a safe PDF you can open.</p>

<p align="center">
  <img src="assets/how-it-works.svg" alt="pdf-sanitizer checks the file, opens it in a sealed container, inspects the pixels that come out, and builds a new PDF from them" width="880">
</p>

Free ebooks and email attachments can hide scripts, links and attached programs that run when you open them. pdf-sanitizer opens the document for you inside a sealed Docker container with no internet and no access to your files. It draws every page as a picture, then builds a new PDF from those pictures and adds the text back with OCR, so you can still search and copy it. A picture of a page can't carry code, so nothing hidden in the original makes it into the copy.

It isn't an antivirus. It never decides whether a document is malicious; it makes a clean copy either way. How far a file gets depends on what it is:

<p align="center">
  <img src="assets/three-files.svg" alt="A PDF with a hidden script gives a safe copy without the script. invoice.pdf.exe is refused at the first step. A PDF that attacks the reader is stopped and gives no copy." width="880">
</p>

Read [docs/security.md](docs/security.md) for what it protects against and what it doesn't.

## Supported formats

You can sanitize **PDF**, **EPUB**, **MOBI**, **FB2** and **CBZ** files. The safe copy is always a PDF.

PDF, EPUB and MOBI are tested on real files. FB2 and CBZ open in the same reader but haven't been tested on real files yet. AZW3 (newer Kindle books), DjVu and Office documents aren't supported, and the tool refuses them with a message saying so.

## Getting started

You need Docker and Python 3.10 or newer. The host side uses only the standard library, so there is nothing to install with pip. On Windows, follow [the right-click steps](#right-click-on-windows) instead: they start from nothing.

```
git clone https://github.com/weilok2021/pdf-sanitizer.git
cd pdf-sanitizer
./pdf-sanitizer setup
```

`setup` builds the sandbox image. It is the only step that needs the internet. About once a month, run `git pull` and then `setup` again to get security updates: `setup` fetches the latest ones for the system, and `git pull` brings a newer PDF reader when there is one. The tool reminds you when the image is over 30 days old. Keep Docker itself up to date too, because it is the wall between a bad document and your computer.

To run `pdf-sanitizer` from any folder, link it onto your `PATH`:

```
ln -s "$PWD/pdf-sanitizer" ~/.local/bin/pdf-sanitizer
```

## Right-click on Windows

This is the easiest way to use it. Set it up once, and you won't need a terminal for your documents again.

<p align="center">
  <img src="assets/right-click.svg" alt="Right-click a document, choose Open with, then pdf-sanitizer. A window shows the progress, and invoice.safe.pdf appears next to the original." width="880">
</p>

1. Install WSL, which runs Linux inside Windows. Open PowerShell as administrator, run `wsl --install`, and restart the computer if it asks.
2. Install [Docker Desktop](https://www.docker.com/products/docker-desktop/) and start it. In its settings, under **Resources → WSL integration**, turn on your Linux distro (usually Ubuntu).
3. Open Ubuntu from the Start menu and run these commands:

   ```
   git clone https://github.com/weilok2021/pdf-sanitizer.git
   cd pdf-sanitizer
   ./pdf-sanitizer setup
   ./pdf-sanitizer install-menu
   ```

4. In File Explorer, right-click a PDF or ebook and choose **Open with → pdf-sanitizer**. The safe copy appears next to the original, with a name ending in `.safe.pdf`.

Docker Desktop has to be running whenever you use the menu. Your default PDF app stays the same, so double-clicking a PDF still opens it as before; choose **Open with** for files you don't trust. If you move the `pdf-sanitizer` folder later, run `install-menu` again from its new place.

For many files at once, select them and choose **Send to → Sanitize document**, which Windows 11 keeps under **Show more options**. To take both entries away, run `./pdf-sanitizer remove-menu`. [docs/windows.md](docs/windows.md) explains how the menu works.

## In the terminal

<p align="center">
  <img src="assets/terminal.svg" alt="pdf-sanitizer refuses invoice.pdf.exe as a program, then makes invoice.safe.pdf from invoice.pdf" width="680">
</p>

```
pdf-sanitizer check invoice.pdf       # say what the file really is; opens nothing
pdf-sanitizer invoice.pdf             # writes invoice.safe.pdf next to it
pdf-sanitizer -o ~/Safe *.pdf *.epub  # many files, saved to another folder
```

Run `pdf-sanitizer --help` for the options: picture sharpness (`--dpi`), skipping OCR (`--no-ocr`), the time limits, and so on. Ctrl+C, or closing the window, stops a run and cleans up its containers and any half-written file.

If the original is damaged, you still get a copy, with a warning that names any pages that came out blank. A page that is too much for OCR, such as a very grainy photo, stays in the copy as a picture you can't search, and the tool names it too.

OCR is the slow part. A 100-page EPUB takes about a minute on a 12-core PC, and `--no-ocr` is about five times faster. The safe copy is usually several times bigger than the original.

On Windows, your Downloads folder is at `/mnt/c/Users/<you>/Downloads` inside WSL.

## Limitations

The safe copy is a stack of page pictures. You lose fillable form fields, digital signatures, clickable links, the table of contents and text reflow. The searchable text comes from OCR, so it can misread a character; check numbers against the picture before you copy them. Password-protected PDFs are refused.

The sealed box is a Docker container and nothing more. A bug in Docker or the Linux kernel could let an attack escape it. A second layer, such as gVisor, isn't there yet.

## Development

```
python3 -m unittest discover -s tests -t .
```

The tests in `tests/test_sandbox.py` need Docker and a built sandbox. They check the container's restrictions, run a PDF and an EPUB packed with scripts, links, attachments and forms through the tool and confirm none of it survives, and feed the host a fake hijacked reader that sends oversized pages, terminal escape codes, or nothing at all.

`container/render.py` is the only code that opens the untrusted document. The host reads just enough to tell what the file is: its first bytes and, for a ZIP-based file such as an EPUB, the list of files inside.

## License

[AGPL-3.0](LICENSE). PyMuPDF, which runs inside the sandbox, uses the same license.
