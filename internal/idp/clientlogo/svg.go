// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package clientlogo

import (
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// An SVG logo is parsed and REBUILT, never cleaned: the stored document is
// made only of elements, attributes and values that matched a closed pattern
// below, so nothing the uploader wrote can survive unless it was understood.
// Anything outside the subset rejects the whole upload with a message that
// names it (scripts, event handlers, style and class, links and xlink:href,
// <image>, <use>, <foreignObject>, style elements, text, other namespaces, entities,
// DOCTYPE). The subset is what a flat or gradient-filled logomark needs: shapes,
// groups and linear/radial gradients that refer to each other inside the file
// by id, and nothing that points outside it.
const (
	maxElements = 300
	maxDepth    = 10
	maxCoord    = 100000
	svgNS       = "http://www.w3.org/2000/svg"
)

var (
	numberRE    = regexp.MustCompile(`^[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]{1,3})?%?$`)
	pathRE      = regexp.MustCompile(`^[MmZzLlHhVvCcSsQqTtAa0-9eE+\-., \t\r\n]+$`)
	pointsRE    = regexp.MustCompile(`^[0-9eE+\-., \t\r\n]+$`)
	transformRE = regexp.MustCompile(`^(?:(?:translate|scale|rotate|matrix|skewX|skewY) ?\([0-9eE+\-., \t\r\n]*\)[, \t\r\n]*)+$`)
	colorRE     = regexp.MustCompile(`^(?:none|currentColor|white|black|transparent|#[0-9a-fA-F]{3}|#[0-9a-fA-F]{6})$`)
	urlRE       = regexp.MustCompile(`^url\(#([A-Za-z][A-Za-z0-9_-]{0,31})\)$`)
	idRE        = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,31}$`)
	keywordRE   = map[string]*regexp.Regexp{
		"fill-rule":       regexp.MustCompile(`^(?:nonzero|evenodd)$`),
		"clip-rule":       regexp.MustCompile(`^(?:nonzero|evenodd)$`),
		"stroke-linecap":  regexp.MustCompile(`^(?:butt|round|square)$`),
		"stroke-linejoin": regexp.MustCompile(`^(?:miter|round|bevel)$`),
		"gradientUnits":   regexp.MustCompile(`^(?:userSpaceOnUse|objectBoundingBox)$`),
		"spreadMethod":    regexp.MustCompile(`^(?:pad|reflect|repeat)$`),
	}
)

// presentation attributes every drawing element and group may carry.
var common = []string{"fill", "stroke", "stroke-width", "stroke-linecap", "stroke-linejoin", "stroke-miterlimit",
	"fill-rule", "clip-rule", "opacity", "fill-opacity", "stroke-opacity", "transform"}

var elements = map[string][]string{
	"g":              common,
	"path":           append([]string{"d"}, common...),
	"rect":           append([]string{"x", "y", "width", "height", "rx", "ry"}, common...),
	"circle":         append([]string{"cx", "cy", "r"}, common...),
	"ellipse":        append([]string{"cx", "cy", "rx", "ry"}, common...),
	"line":           append([]string{"x1", "y1", "x2", "y2"}, common...),
	"polyline":       append([]string{"points"}, common...),
	"polygon":        append([]string{"points"}, common...),
	"defs":           nil,
	"linearGradient": {"id", "x1", "y1", "x2", "y2", "gradientUnits", "gradientTransform", "spreadMethod"},
	"radialGradient": {"id", "cx", "cy", "r", "fx", "fy", "gradientUnits", "gradientTransform", "spreadMethod"},
	"stop":           {"offset", "stop-color", "stop-opacity"},
}

func attrOK(name, v string) bool {
	switch name {
	case "d":
		return pathRE.MatchString(v)
	case "points":
		return pointsRE.MatchString(v)
	case "transform", "gradientTransform":
		return transformRE.MatchString(v)
	case "id":
		return idRE.MatchString(v)
	case "fill", "stroke":
		return colorRE.MatchString(v) || urlRE.MatchString(v)
	case "stop-color":
		return colorRE.MatchString(v)
	}
	if re, ok := keywordRE[name]; ok {
		return re.MatchString(v)
	}
	return len(v) <= 32 && numberRE.MatchString(v)
}

// ParseSVG validates an SVG document and returns its rebuilt, canonical form.
func ParseSVG(src []byte) ([]byte, error) {
	if !utf8.Valid(src) {
		return nil, errors.New("logo is not valid UTF-8")
	}
	d := xml.NewDecoder(strings.NewReader(strings.TrimPrefix(string(src), "\ufeff")))
	d.Strict = true
	var (
		out, viewBox, rootFill string
		body                   strings.Builder
		stack                  []string
		n                      int
		rootDone, drew         bool
		ids, refs              []string
		skip                   int // depth inside <title> / <desc>, whose text is dropped
	)
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, errors.New("logo is not well-formed XML (entities and unquoted attributes are not accepted)")
		}
		switch t := tok.(type) {
		case xml.Comment:
		case xml.ProcInst:
			if t.Target != "xml" || n > 0 {
				return nil, errors.New("logo: processing instructions are not allowed")
			}
		case xml.Directive:
			return nil, errors.New("logo: DOCTYPE and other directives are not allowed")
		case xml.CharData:
			if skip == 0 && strings.TrimSpace(string(t)) != "" {
				return nil, errors.New("logo: text content is not allowed (convert text to paths)")
			}
		case xml.StartElement:
			n++
			if n > maxElements {
				return nil, fmt.Errorf("logo has more than %d elements", maxElements)
			}
			if t.Name.Space != "" && t.Name.Space != svgNS {
				return nil, errors.New("logo: elements from other namespaces are not allowed")
			}
			name := t.Name.Local
			seen := map[string]bool{}
			for _, a := range t.Attr {
				if a.Name.Space != "" {
					return nil, errors.New("logo: namespaced attributes (such as xlink:href) are not allowed")
				}
				if seen[a.Name.Local] {
					return nil, errors.New("logo: duplicate attribute")
				}
				seen[a.Name.Local] = true
			}
			if skip > 0 {
				return nil, errors.New("logo: elements inside title or desc are not allowed")
			}
			if len(stack) == 0 {
				if rootDone || name != "svg" {
					return nil, errors.New("logo must be exactly one <svg> document")
				}
				rootDone = true
				if viewBox, rootFill, err = rootAttrs(t.Attr); err != nil {
					return nil, err
				}
				stack = append(stack, name)
				continue
			}
			if name == "title" || name == "desc" {
				if len(t.Attr) > 0 {
					return nil, fmt.Errorf("logo: <%s> takes no attributes", name)
				}
				skip++
				stack = append(stack, name)
				continue
			}
			allowed, ok := elements[name]
			if !ok {
				return nil, fmt.Errorf("logo: element <%s> is not allowed (only g, path, rect, circle, ellipse, line, polyline, polygon, defs, linearGradient, radialGradient, stop)", clip(name))
			}
			if len(stack) >= maxDepth {
				return nil, errors.New("logo is nested too deeply")
			}
			body.WriteString("<" + name)
			for _, a := range t.Attr {
				k, v := a.Name.Local, strings.TrimSpace(a.Value)
				if !slices.Contains(allowed, k) {
					return nil, fmt.Errorf("logo: attribute %q is not allowed on <%s> (use presentation attributes, not style, class or event handlers)", clip(k), name)
				}
				if !attrOK(k, v) {
					return nil, fmt.Errorf("logo: attribute %q of <%s> has a value that is not allowed", k, name)
				}
				switch {
				case k == "id":
					if slices.Contains(ids, v) {
						return nil, errors.New("logo: duplicate id " + v)
					}
					ids = append(ids, v)
				case urlRE.MatchString(v):
					refs = append(refs, urlRE.FindStringSubmatch(v)[1])
				}
				// The value matched a pattern without quotes, ampersands or
				// angle brackets; escaping is a second line of defence.
				body.WriteString(" " + k + `="` + html.EscapeString(v) + `"`)
			}
			body.WriteString(">")
			switch name {
			case "path", "rect", "circle", "ellipse", "line", "polyline", "polygon":
				drew = true
			}
			stack = append(stack, name)
		case xml.EndElement:
			if len(stack) == 0 {
				return nil, errors.New("logo is not well-formed XML")
			}
			name := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if name == "title" || name == "desc" {
				skip--
			} else if len(stack) > 0 {
				body.WriteString("</" + name + ">")
			}
		}
	}
	if !rootDone || len(stack) != 0 {
		return nil, errors.New("logo must be exactly one <svg> document")
	}
	if !drew {
		return nil, errors.New("logo draws nothing")
	}
	for _, r := range refs {
		if !slices.Contains(ids, r) {
			return nil, errors.New("logo refers to #" + r + ", which the file does not define (references to other files are not allowed)")
		}
	}
	fill := ""
	if rootFill != "" {
		fill = ` fill="` + html.EscapeString(rootFill) + `"`
	}
	out = `<svg xmlns="` + svgNS + `" viewBox="` + html.EscapeString(viewBox) + `"` + fill + `>` + body.String() + `</svg>`
	return []byte(out), nil
}

func clip(s string) string {
	if len(s) > 32 {
		s = s[:32]
	}
	return s
}

// rootAttrs validates the attributes of <svg>. Only viewBox (required) and fill
// are kept; xmlns, version, width, height, role and aria-label are accepted and
// dropped because the page sets the size and labels the image itself.
func rootAttrs(attrs []xml.Attr) (viewBox, fill string, err error) {
	for _, a := range attrs {
		v := strings.TrimSpace(a.Value)
		switch a.Name.Local {
		case "xmlns":
			if v != svgNS {
				return "", "", errors.New("logo: the default namespace must be SVG")
			}
		case "version":
			if v != "1.0" && v != "1.1" && v != "2" {
				return "", "", errors.New("logo: unknown SVG version")
			}
		case "width", "height":
			if len(v) > 32 || !numberRE.MatchString(strings.TrimSuffix(v, "px")) {
				return "", "", errors.New("logo: width and height must be numbers")
			}
		case "role":
			if v != "img" {
				return "", "", errors.New(`logo: role must be "img"`)
			}
		case "aria-label":
			if len(v) > 128 {
				return "", "", errors.New("logo: aria-label is too long")
			}
		case "fill":
			if !colorRE.MatchString(v) {
				return "", "", errors.New("logo: fill must be a colour")
			}
			fill = v
		case "viewBox":
			f := strings.FieldsFunc(v, func(r rune) bool { return r == ' ' || r == ',' || r == '\t' || r == '\n' || r == '\r' })
			if len(f) != 4 {
				return "", "", errors.New("logo: viewBox must be four numbers")
			}
			var num [4]float64
			for i, s := range f {
				x, perr := strconv.ParseFloat(s, 64)
				if perr != nil || math.IsNaN(x) || math.Abs(x) > maxCoord || !numberRE.MatchString(s) {
					return "", "", errors.New("logo: viewBox must be four numbers")
				}
				num[i] = x
			}
			if num[2] <= 0 || num[3] <= 0 {
				return "", "", errors.New("logo: viewBox width and height must be positive")
			}
			viewBox = strings.Join(f, " ")
		default:
			return "", "", fmt.Errorf("logo: attribute %q is not allowed on <svg>", clip(a.Name.Local))
		}
	}
	if viewBox == "" {
		return "", "", errors.New("logo: <svg> needs a viewBox")
	}
	return viewBox, fill, nil
}
