"""Real-format office documents written with the standard library only.

.docx and .xlsx are Office Open XML zip packages; .pdf is a small PDF 1.4
writer. Each carries document metadata (author, last modified by, company,
created and modified dates, revision) that agrees with the world model and
with the file's mtime. If python-pptx is installed, .pptx decks are written
too; otherwise callers fall back to another format.
"""
from __future__ import annotations

import datetime as dt
import io
import zipfile
from typing import Optional
from xml.sax.saxutils import escape


def _iso(ts: int) -> str:
    return dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _zip(parts: list, ts: int) -> bytes:
    buf = io.BytesIO()
    d = dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc)
    stamp = (max(1980, d.year), d.month, d.day, d.hour, d.minute, d.second - d.second % 2)
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in parts:
            zi = zipfile.ZipInfo(name, stamp)
            zi.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(zi, data if isinstance(data, bytes) else data.encode("utf-8"))
    return buf.getvalue()


def _core(title: str, author: str, modified_by: str, created: int, modified: int, revision: int) -> str:
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
            'xmlns:dcmitype="http://purl.org/dc/dcmitype/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
            f"<dc:title>{escape(title)}</dc:title><dc:creator>{escape(author)}</dc:creator>"
            f"<cp:lastModifiedBy>{escape(modified_by)}</cp:lastModifiedBy><cp:revision>{revision}</cp:revision>"
            f'<dcterms:created xsi:type="dcterms:W3CDTF">{_iso(created)}</dcterms:created>'
            f'<dcterms:modified xsi:type="dcterms:W3CDTF">{_iso(modified)}</dcterms:modified></cp:coreProperties>')


def _app(app: str, company: str, extra: str = "") -> str:
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" '
            'xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">'
            f"<Template>Normal.dotm</Template><TotalTime>{len(company) * 7}</TotalTime><Application>{app}</Application>{extra}"
            f"<DocSecurity>0</DocSecurity><Company>{escape(company)}</Company><AppVersion>16.0000</AppVersion></Properties>")


_RELS = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
         '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
         '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>'
         '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>'
         '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="{main}"/>'
         '</Relationships>')


def docx(title: str, paragraphs: list, author: str, modified_by: str, company: str, created: int, modified: int,
         revision: int = 3) -> bytes:
    """paragraphs: list of (style, text) where style is 'Title', 'Heading1', 'Heading2' or ''."""
    body = ""
    for style, text in paragraphs:
        ppr = f'<w:pPr><w:pStyle w:val="{style}"/></w:pPr>' if style else ""
        body += f'<w:p>{ppr}<w:r><w:t xml:space="preserve">{escape(text)}</w:t></w:r></w:p>'
    doc = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
           '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>'
           f'{body}<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" w:header="708" w:footer="708" w:gutter="0"/></w:sectPr></w:body></w:document>')
    styles = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
              '<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
              '<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri"/><w:sz w:val="22"/></w:rPr></w:rPrDefault></w:docDefaults>'
              '<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>'
              '<w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:basedOn w:val="Normal"/><w:rPr><w:sz w:val="56"/></w:rPr></w:style>'
              '<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:rPr><w:b/><w:sz w:val="32"/></w:rPr></w:style>'
              '<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/><w:rPr><w:b/><w:sz w:val="26"/></w:rPr></w:style>'
              '</w:styles>')
    ct = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
          '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
          '<Default Extension="xml" ContentType="application/xml"/>'
          '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
          '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>'
          '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
          '<Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/></Types>')
    doc_rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>')
    words = sum(len(t.split()) for _, t in paragraphs)
    return _zip([("[Content_Types].xml", ct), ("_rels/.rels", _RELS.format(main="word/document.xml")),
                 ("word/document.xml", doc), ("word/styles.xml", styles), ("word/_rels/document.xml.rels", doc_rels),
                 ("docProps/core.xml", _core(title, author, modified_by, created, modified, revision)),
                 ("docProps/app.xml", _app("Microsoft Office Word", company, f"<Pages>{max(1, words // 400)}</Pages><Words>{words}</Words>"))], modified)


def _col(i: int) -> str:
    s = ""
    i += 1
    while i:
        i, r = divmod(i - 1, 26)
        s = chr(65 + r) + s
    return s


def xlsx(title: str, sheets: list, author: str, modified_by: str, company: str, created: int, modified: int,
         revision: int = 2) -> bytes:
    """sheets: list of (name, rows) where rows is a list of lists of str/int/float."""
    parts = []
    wb_sheets = ""
    wb_rels = ""
    ct_over = ""
    for i, (name, rows) in enumerate(sheets, 1):
        xml_rows = ""
        for r_i, row in enumerate(rows, 1):
            cells = ""
            for c_i, v in enumerate(row):
                ref = f"{_col(c_i)}{r_i}"
                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    cells += f'<c r="{ref}"><v>{v}</v></c>'
                else:
                    cells += f'<c r="{ref}" t="inlineStr"><is><t>{escape(str(v))}</t></is></c>'
            xml_rows += f'<row r="{r_i}">{cells}</row>'
        parts.append((f"xl/worksheets/sheet{i}.xml",
                      '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
                      '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                      f"<sheetData>{xml_rows}</sheetData></worksheet>"))
        wb_sheets += f'<sheet name="{escape(name[:31])}" sheetId="{i}" r:id="rId{i}"/>'
        wb_rels += f'<Relationship Id="rId{i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{i}.xml"/>'
        ct_over += f'<Override PartName="/xl/worksheets/sheet{i}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
    wb = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
          '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
          'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
          f"<sheets>{wb_sheets}</sheets></workbook>")
    ct = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
          '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
          '<Default Extension="xml" ContentType="application/xml"/>'
          '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
          f"{ct_over}"
          '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
          '<Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/></Types>')
    rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            f'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">{wb_rels}</Relationships>')
    return _zip([("[Content_Types].xml", ct), ("_rels/.rels", _RELS.format(main="xl/workbook.xml")), ("xl/workbook.xml", wb),
                 ("xl/_rels/workbook.xml.rels", rels)] + parts +
                [("docProps/core.xml", _core(title, author, modified_by, created, modified, revision)),
                 ("docProps/app.xml", _app("Microsoft Excel", company))], modified)


def _pdf_date(ts: int, offset: str = "+00'00'") -> str:
    return "D:" + dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).strftime("%Y%m%d%H%M%S") + offset


def _pdf_str(s: str) -> str:
    s = s.encode("latin-1", "replace").decode("latin-1")
    return "(" + s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)") + ")"


def pdf(title: str, lines: list, author: str, creator: str, created: int, modified: int,
        producer: str = "Microsoft: Print To PDF") -> bytes:
    """A text PDF with an Info dictionary. lines: list of str (wrapped by the caller)."""
    pages = [lines[i:i + 48] for i in range(0, max(1, len(lines)), 48)] or [[]]
    objs: list = []
    font_id = 3
    page_ids = []
    content_ids = []
    n = 4
    for _ in pages:
        page_ids.append(n)
        content_ids.append(n + 1)
        n += 2
    info_id = n
    objs.append((1, "<< /Type /Catalog /Pages 2 0 R >>"))
    objs.append((2, f"<< /Type /Pages /Kids [{' '.join(f'{i} 0 R' for i in page_ids)}] /Count {len(pages)} >>"))
    objs.append((font_id, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"))
    for pid, cid, pl in zip(page_ids, content_ids, pages):
        stream = "BT /F1 10 Tf 56 790 Td 13 TL\n" + "".join(f"{_pdf_str(l)} '\n" for l in pl) + "ET"
        objs.append((pid, f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 {font_id} 0 R >> >> /Contents {cid} 0 R >>"))
        objs.append((cid, f"<< /Length {len(stream.encode('latin-1', 'replace'))} >>\nstream\n{stream}\nendstream"))
    objs.append((info_id, f"<< /Title {_pdf_str(title)} /Author {_pdf_str(author)} /Creator {_pdf_str(creator)} "
                          f"/Producer {_pdf_str(producer)} /CreationDate {_pdf_str(_pdf_date(created))} /ModDate {_pdf_str(_pdf_date(modified))} >>"))
    out = io.BytesIO()
    out.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = {}
    for oid, body in sorted(objs):
        offsets[oid] = out.tell()
        out.write(f"{oid} 0 obj\n{body}\nendobj\n".encode("latin-1", "replace"))
    xref = out.tell()
    total = max(offsets) + 1
    out.write(f"xref\n0 {total}\n0000000000 65535 f \n".encode())
    for i in range(1, total):
        out.write(f"{offsets.get(i, 0):010d} 00000 n \n".encode())
    out.write(f"trailer\n<< /Size {total} /Root 1 0 R /Info {info_id} 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
    return out.getvalue()


def pptx(title: str, slides: list, author: str, company: str, created: int, modified: int) -> Optional[bytes]:
    """A deck via python-pptx when installed; None otherwise. slides: list of (title, [bullets])."""
    try:
        from pptx import Presentation  # type: ignore
    except Exception:
        return None
    prs = Presentation()
    for st, bullets in slides:
        s = prs.slides.add_slide(prs.slide_layouts[1])
        s.shapes.title.text = st
        body = s.placeholders[1].text_frame
        for i, b in enumerate(bullets):
            (body.paragraphs[0] if i == 0 else body.add_paragraph()).text = b
    cp = prs.core_properties
    cp.title, cp.author, cp.last_modified_by = title, author, author
    cp.created = dt.datetime.fromtimestamp(created, tz=dt.timezone.utc).replace(tzinfo=None)
    cp.modified = dt.datetime.fromtimestamp(modified, tz=dt.timezone.utc).replace(tzinfo=None)
    cp.revision = 4
    buf = io.BytesIO()
    prs.save(buf)
    return buf.getvalue()


def wrap(text: str, width: int = 95) -> list:
    out = []
    for para in text.split("\n"):
        line = ""
        for w in para.split(" "):
            if len(line) + len(w) + 1 > width:
                out.append(line)
                line = w
            else:
                line = (line + " " + w).strip()
        out.append(line)
    return out
