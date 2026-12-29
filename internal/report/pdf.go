// SPDX-License-Identifier: AGPL-3.0-only
package report

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"fmt"
	"strings"
	"time"
)

// PDFDocument represents a PDF being built.
type PDFDocument struct {
	pages      []*PDFPage
	fonts      map[string]*PDFFont
	catalog    *PDFObject
	pagesObj   *PDFObject
	nextObjID  int
	objects    []*PDFObject
	info       *PDFObject
	creator    string
	producer   string
	title      string
	createdAt  time.Time
	pageWidth  float64
	pageHeight float64
	margin     float64
}

// PDFPage represents a single page in the document.
type PDFPage struct {
	doc       *PDFDocument
	content   *bytes.Buffer
	resources *PDFResources
	objects   []*PDFObject
	mediaBox  [4]float64
}

// PDFResources holds fonts and other resources for a page.
type PDFResources struct {
	fonts map[string]*PDFFont
}

// PDFFont represents a PDF font (using built-in PDF fonts).
type PDFFont struct {
	name     string
	baseFont string
	encoding string
	obj      *PDFObject
}

// PDFObject represents a PDF object in the file.
type PDFObject struct {
	id     int
	data   []byte
	stream bool
	filter string
}

// NewPDFDocument creates a new PDF document with default A4 page size.
func NewPDFDocument(title, creator string) *PDFDocument {
	now := time.Now().UTC()
	doc := &PDFDocument{
		pages:      make([]*PDFPage, 0),
		fonts:      make(map[string]*PDFFont),
		nextObjID:  1,
		objects:    make([]*PDFObject, 0),
		creator:    creator,
		producer:   "Ruru Security Platform",
		title:      title,
		createdAt:  now,
		pageWidth:  595.28, // A4 width in points
		pageHeight: 841.89, // A4 height in points
		margin:     50,
	}

	// Create standard fonts
	doc.registerStandardFonts()

	// Create catalog and pages objects
	doc.catalog = doc.newObject()
	doc.pagesObj = doc.newObject()

	return doc
}

// registerStandardFonts registers the 14 standard PDF fonts (Latin-1 only).
// Note: Only Latin-1 characters are supported with built-in fonts.
// Non-Latin text (CJK, Arabic, etc.) will be replaced with '?'.
// For full Unicode support, a Unicode font (e.g., DejaVu Sans) would need to be embedded.
func (d *PDFDocument) registerStandardFonts() {
	fonts := []struct {
		name     string
		baseFont string
	}{
		{"Helvetica", "Helvetica"},
		{"Helvetica-Bold", "Helvetica-Bold"},
		{"Helvetica-Oblique", "Helvetica-Oblique"},
		{"Helvetica-BoldOblique", "Helvetica-BoldOblique"},
		{"Times-Roman", "Times-Roman"},
		{"Times-Bold", "Times-Bold"},
		{"Times-Italic", "Times-Italic"},
		{"Times-BoldItalic", "Times-BoldItalic"},
		{"Courier", "Courier"},
		{"Courier-Bold", "Courier-Bold"},
		{"Courier-Oblique", "Courier-Oblique"},
		{"Courier-BoldOblique", "Courier-BoldOblique"},
		{"Symbol", "Symbol"},
		{"ZapfDingbats", "ZapfDingbats"},
	}

	for _, f := range fonts {
		font := &PDFFont{
			name:     f.name,
			baseFont: f.baseFont,
			encoding: "WinAnsiEncoding",
		}
		d.fonts[f.name] = font
	}
}

// newObject creates a new PDF object.
func (d *PDFDocument) newObject() *PDFObject {
	obj := &PDFObject{id: d.nextObjID}
	d.nextObjID++
	d.objects = append(d.objects, obj)
	return obj
}

// AddPage adds a new page to the document.
func (d *PDFDocument) AddPage() *PDFPage {
	page := &PDFPage{
		doc:       d,
		content:   new(bytes.Buffer),
		resources: &PDFResources{fonts: make(map[string]*PDFFont)},
		objects:   make([]*PDFObject, 0),
		mediaBox:  [4]float64{0, 0, d.pageWidth, d.pageHeight},
	}
	d.pages = append(d.pages, page)
	return page
}

// GetFont returns a font by name, registering it on the page if needed.
func (p *PDFPage) GetFont(name string) *PDFFont {
	font, ok := p.doc.fonts[name]
	if !ok {
		font = p.doc.fonts["Helvetica"]
	}
	if _, ok := p.resources.fonts[name]; !ok {
		p.resources.fonts[name] = font
	}
	return font
}

// TextWidth calculates the width of text in points for a given font and size.
func (f *PDFFont) TextWidth(text string, size float64) float64 {
	// Approximate widths for standard fonts (Helvetica metrics)
	// This is a simplified version; real PDF would use font metrics
	avgCharWidth := 0.5 * size
	if strings.Contains(f.baseFont, "Courier") {
		avgCharWidth = 0.6 * size
	}
	return float64(len(text)) * avgCharWidth
}

// WriteText writes text at the current position.
func (p *PDFPage) WriteText(x, y, size float64, font *PDFFont, text string) {
	if font == nil {
		font = p.GetFont("Helvetica")
	}
	// Escape special characters
	text = escapePDFString(text)
	p.content.WriteString(fmt.Sprintf("BT /%s %.2f Tf %.2f %.2f Td (%s) Tj ET\n",
		font.name, size, x, y, text))
}

// WriteTextWrapped writes text with word wrapping.
func (p *PDFPage) WriteTextWrapped(x, y, width, size float64, font *PDFFont, text string, lineHeight float64) float64 {
	if font == nil {
		font = p.GetFont("Helvetica")
	}
	if lineHeight == 0 {
		lineHeight = size * 1.2
	}

	words := strings.Fields(text)
	if len(words) == 0 {
		return y
	}

	currentX := x
	currentY := y
	currentLine := ""

	for _, word := range words {
		testLine := currentLine
		if testLine != "" {
			testLine += " "
		}
		testLine += word

		w := font.TextWidth(testLine, size)
		if w > width && currentLine != "" {
			// Write current line
			p.WriteText(currentX, currentY, size, font, currentLine)
			currentY -= lineHeight
			currentLine = word
			currentX = x
		} else {
			currentLine = testLine
		}
	}

	if currentLine != "" {
		p.WriteText(currentX, currentY, size, font, currentLine)
		currentY -= lineHeight
	}

	return currentY
}

// DrawRect draws a rectangle.
func (p *PDFPage) DrawRect(x, y, width, height float64, fill bool, r, g, b float64) {
	if fill {
		p.content.WriteString(fmt.Sprintf("%.3f %.3f %.3f rg ", r, g, b))
		p.content.WriteString(fmt.Sprintf("%.2f %.2f %.2f %.2f re f\n", x, y, width, height))
		p.content.WriteString("0 0 0 rg\n")
	} else {
		p.content.WriteString(fmt.Sprintf("%.2f %.2f %.2f %.2f re S\n", x, y, width, height))
	}
}

// DrawLine draws a line.
func (p *PDFPage) DrawLine(x1, y1, x2, y2, width float64, r, g, b float64) {
	p.content.WriteString(fmt.Sprintf("%.3f %.3f %.3f RG %.2f w %.2f %.2f m %.2f %.2f l S\n", r, g, b, width, x1, y1, x2, y2))
	p.content.WriteString("0 0 0 RG 1 w\n")
}

// finalize finalizes the page and creates its PDF objects.
func (p *PDFPage) finalize() *PDFObject {
	// Create content stream object
	contentObj := p.doc.newObject()
	contentObj.stream = true
	contentObj.filter = "FlateDecode"
	contentObj.data = p.content.Bytes()

	// Create resources object
	resourcesObj := p.doc.newObject()
	fontDict := ""
	for name, font := range p.resources.fonts {
		if font.obj == nil {
			font.obj = p.doc.newObject()
			font.obj.data = []byte(fmt.Sprintf("/Type /Font /Subtype /Type1 /BaseFont /%s /Encoding /%s",
				font.baseFont, font.encoding))
		}
		fontDict += fmt.Sprintf("/%s %d 0 R ", name, font.obj.id)
	}
	resourcesObj.data = []byte(fmt.Sprintf("<< /Font << %s >> >>", fontDict))

	// Create page object
	pageObj := p.doc.newObject()
	pageObj.data = []byte(fmt.Sprintf(
		"/Type /Page /Parent %d 0 R /MediaBox [0 0 %.2f %.2f] /Resources %d 0 R /Contents %d 0 R",
		p.doc.pagesObj.id, p.mediaBox[2], p.mediaBox[3], resourcesObj.id, contentObj.id))

	p.objects = append(p.objects, contentObj, resourcesObj, pageObj)
	return pageObj
}

// Build generates the final PDF bytes.
func (d *PDFDocument) Build() ([]byte, error) {
	// Finalize all pages
	pageRefs := make([]string, len(d.pages))
	for i, page := range d.pages {
		pageObj := page.finalize()
		pageRefs[i] = fmt.Sprintf("%d 0 R", pageObj.id)
	}

	// Update pages object
	d.pagesObj.data = []byte(fmt.Sprintf(
		"/Type /Pages /Kids [%s] /Count %d",
		strings.Join(pageRefs, " "), len(d.pages)))

	// Update catalog
	d.catalog.data = []byte(fmt.Sprintf("/Type /Catalog /Pages %d 0 R", d.pagesObj.id))

	// Create info object
	d.info = d.newObject()
	d.info.data = []byte(fmt.Sprintf(
		"/Title (%s) /Creator (%s) /Producer (%s) /CreationDate (D:%s) /ModDate (D:%s)",
		escapePDFString(d.title),
		escapePDFString(d.creator),
		escapePDFString(d.producer),
		d.createdAt.Format("20060102150405Z"),
		time.Now().UTC().Format("20060102150405Z")))

	// Write PDF file
	var buf bytes.Buffer
	buf.WriteString("%PDF-1.7\n")

	// Write objects
	offsets := make([]int, d.nextObjID)
	for _, obj := range d.objects {
		offsets[obj.id] = buf.Len()
		buf.WriteString(fmt.Sprintf("%d 0 obj\n", obj.id))
		if obj.stream {
			compressed, err := compressZlib(obj.data)
			if err != nil {
				return nil, err
			}
			buf.WriteString(fmt.Sprintf("<< /Length %d /Filter /%s >>\nstream\n", len(compressed), obj.filter))
			buf.Write(compressed)
			buf.WriteString("\nendstream\n")
		} else {
			buf.WriteString("<< ")
			buf.Write(obj.data)
			buf.WriteString(" >>\n")
		}
		buf.WriteString("endobj\n")
	}

	// Write xref table
	xrefStart := buf.Len()
	buf.WriteString("xref\n")
	buf.WriteString(fmt.Sprintf("0 %d\n", d.nextObjID))
	buf.WriteString("0000000000 65535 f \n")
	for i := 1; i < d.nextObjID; i++ {
		buf.WriteString(fmt.Sprintf("%010d 00000 n \n", offsets[i]))
	}

	// Write trailer
	buf.WriteString("trailer\n")
	buf.WriteString(fmt.Sprintf("<< /Size %d /Root %d 0 R /Info %d 0 R >>\n", d.nextObjID, d.catalog.id, d.info.id))
	buf.WriteString("startxref\n")
	buf.WriteString(fmt.Sprintf("%d\n", xrefStart))
	buf.WriteString("%%EOF\n")

	return buf.Bytes(), nil
}

// compressZlib compresses data using zlib.
func compressZlib(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// escapePDFString escapes special characters in a PDF string.
func escapePDFString(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "(", "\\(")
	s = strings.ReplaceAll(s, ")", "\\)")
	s = strings.ReplaceAll(s, "\n", "\\n")
	s = strings.ReplaceAll(s, "\r", "\\r")
	s = strings.ReplaceAll(s, "\t", "\\t")
	s = strings.ReplaceAll(s, "\x00", "")
	return s
}

// SHA256 returns the SHA-256 hash of the PDF bytes.
func SHA256(data []byte) [32]byte {
	return sha256.Sum256(data)
}

// Table helps create simple tables in PDF.
type Table struct {
	page        *PDFPage
	x, y        float64
	colWidths   []float64
	colCount    int
	rowHeight   float64
	headerFont  *PDFFont
	bodyFont    *PDFFont
	headerSize  float64
	bodySize    float64
	headerColor [3]float64
	altRowColor [3]float64
	borderColor [3]float64
}

// NewTable creates a new table helper.
func NewTable(page *PDFPage, x, y float64, colWidths []float64) *Table {
	return &Table{
		page:        page,
		x:           x,
		y:           y,
		colWidths:   colWidths,
		colCount:    len(colWidths),
		rowHeight:   18,
		headerFont:  page.GetFont("Helvetica-Bold"),
		bodyFont:    page.GetFont("Helvetica"),
		headerSize:  9,
		bodySize:    9,
		headerColor: [3]float64{0.15, 0.46, 0.43}, // teal
		altRowColor: [3]float64{0.95, 0.98, 0.98},
		borderColor: [3]float64{0.75, 0.82, 0.82},
	}
}

// DrawHeader draws the table header row.
func (t *Table) DrawHeader(headers []string) {
	x := t.x
	t.page.content.WriteString(fmt.Sprintf("%.3f %.3f %.3f rg\n", t.headerColor[0], t.headerColor[1], t.headerColor[2]))
	for i, header := range headers {
		if i >= t.colCount {
			break
		}
		w := t.colWidths[i]
		t.page.content.WriteString(fmt.Sprintf("%.2f %.2f %.2f %.2f re f\n", x, t.y, w, t.rowHeight))
		t.page.WriteText(x+2, t.y+t.rowHeight-12, t.headerSize, t.headerFont, header)
		x += w
	}
	t.page.content.WriteString("0 0 0 rg\n")
	t.y -= t.rowHeight
}

// DrawRow draws a table row.
func (t *Table) DrawRow(cells []string, isAlt bool) {
	x := t.x
	if isAlt {
		t.page.content.WriteString(fmt.Sprintf("%.3f %.3f %.3f rg\n", t.altRowColor[0], t.altRowColor[1], t.altRowColor[2]))
		t.page.content.WriteString(fmt.Sprintf("%.2f %.2f %.2f %.2f re f\n", x, t.y, sumWidths(t.colWidths), t.rowHeight))
		t.page.content.WriteString("0 0 0 rg\n")
	}

	// Draw cell borders
	t.page.content.WriteString(fmt.Sprintf("%.3f %.3f %.3f RG\n", t.borderColor[0], t.borderColor[1], t.borderColor[2]))
	for i, cell := range cells {
		if i >= t.colCount {
			break
		}
		w := t.colWidths[i]
		t.page.content.WriteString(fmt.Sprintf("%.2f %.2f %.2f %.2f re S\n", x, t.y, w, t.rowHeight))
		t.page.WriteText(x+2, t.y+t.rowHeight-12, t.bodySize, t.bodyFont, cell)
		x += w
	}
	t.page.content.WriteString("0 0 0 RG\n")
	t.y -= t.rowHeight
}

// Y returns the current Y position after the table.
func (t *Table) Y() float64 {
	return t.y
}

func sumWidths(widths []float64) float64 {
	sum := 0.0
	for _, w := range widths {
		sum += w
	}
	return sum
}
