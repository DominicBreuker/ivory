package xmldsig

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// libxmlDocs are whole documents with unusual or ill-formed XML outside
// the root element or in its prolog.
var libxmlDocs = []string{
	// Declarations.
	`<?xml version="1.0"?><a/>`,
	`<?xml version="1.1"?><a/>`,
	`<?xml version="2.0"?><a/>`,
	`<?xml version='1.0' encoding='utf-8' standalone='yes'?><a/>`,
	`<?xml version="1.0" standalone="maybe"?><a/>`,
	`<?xml encoding="UTF-8"?><a/>`,
	`<?xml version="1.0" encoding="UTF-8" version="1.0"?><a/>`,
	`<?xml standalone="yes" version="1.0"?><a/>`,
	`<?xml version="1.0"encoding="UTF-8"?><a/>`,
	`<?xml version="1.0" encoding="utf8"?><a/>`,
	`<?xml version="1.0" encoding="US-ASCII"?><a/>`,
	`<?xml version="1.0" encoding="UTF-16"?><a/>`,
	`<?xml?><a/>`,
	`<?xml ?><a/>`,
	` <?xml version="1.0"?><a/>`,
	"\n<?xml version=\"1.0\"?><a/>",
	"\ufeff<a/>",
	"\ufeff<?xml version=\"1.0\"?><a/>",
	"\ufeff\ufeff<a/>",
	`<?XML version="1.0"?><a/>`,
	`<?xml-stylesheet href="x"?><a/>`,
	`<?xmlfoo x?><a/>`,
	// Processing instructions and comments around the root.
	`<?pi?><a/>`,
	`<?pi x?><a/><?pi y?>`,
	`<?pi   x  y  ?><a/>`,
	`<?pi x??><a/>`,
	`<?pi?x?><a/>`,
	`<? pi?><a/>`,
	`<?p:i x?><a/>`,
	`<!-- c --><a/><!-- d -->`,
	`<!-- a -- b --><a/>`,
	`<!-- a ---><a/>`,
	`<!----><a/>`,
	`<!---><a/>`,
	`<a/><!-- c -->x`,
	// Text and markup outside the root.
	`<a/>x`,
	"<a/>\n \t\r\n",
	"\n\n<a/>\n\n",
	`x<a/>`,
	`<a/><b/>`,
	`<a/></a>`,
	`<![CDATA[x]]><a/>`,
	`<a/><![CDATA[]]>`,
	"<a/>\u00a0",
	`&amp;<a/>`,
	"",
	" ",
	`<a>`,
	`</a>`,
	`<a></b>`,
	// DTDs.
	`<!DOCTYPE a><a/>`,
	`<!DOCTYPE a [<!ENTITY e "x">]><a>&e;</a>`,
	`<!DOCTYPE a SYSTEM "http://127.0.0.1/x.dtd"><a/>`,
	`<!ELEMENT a ANY><a/>`,
}

// libxmlElements are root elements; libxml2Inputs also puts each into a
// namespaced parent with an Id.
var libxmlElements = []string{
	// Names.
	`<a/>`,
	`<a />`,
	"<a\t\r\n/>",
	`<a/ >`,
	`< a/>`,
	`<a></a >`,
	`<a></ a>`,
	`<1a/>`,
	`<-a/>`,
	`<.a/>`,
	`<_a/>`,
	`<a-b.c_d/>`,
	`<a·b/>`,
	`<ä/>`,
	`<𝔞/>`,
	"<a\u0301/>",
	"<\u0301a/>",
	"<a\u2028/>",
	"<a\ufffd/>",
	`<a:b:c xmlns:a="urn:a"/>`,
	`<:a/>`,
	`<a:/>`,
	`<A/>`,
	// Attributes.
	`<a b="1"/>`,
	`<a b='1'/>`,
	`<a b = "1"/>`,
	`<a b="1"c="2"/>`,
	`<a b="1" b="2"/>`,
	`<a b=1/>`,
	`<a b/>`,
	`<a b=""/>`,
	`<a b="<"/>`,
	`<a b=">"/>`,
	`<a b="&"/>`,
	`<a b="&lt;&gt;&amp;&quot;&apos;"/>`,
	`<a b='"'/>`,
	`<a b="'"/>`,
	`<a b="&#60;"/>`,
	`<a b="&#9;"/>`,
	`<a b="&#10;"/>`,
	`<a b="&#13;"/>`,
	`<a b="&#x20;x&#x20;"/>`,
	"<a b=\"x\ty\"/>",
	"<a b=\"x\ny\"/>",
	"<a b=\"x\r\ny\"/>",
	`<a b="&e;"/>`,
	`<a b="&#0;"/>`,
	"<a b=\"\x01\"/>",
	`<a z="1" b="2" m="3"/>`,
	`<a 1b="x"/>`,
	`<a b:="1"/>`,
	`<a :b="1"/>`,
	`<a ü="1"/>`,
	`<a B="1" b="2"/>`,
	// Character data.
	`<a>x</a>`,
	`<a>]]></a>`,
	`<a>]]]]></a>`,
	`<a>]] ></a>`,
	`<a>]</a>`,
	`<a>&lt;&gt;&amp;&quot;&apos;</a>`,
	`<a>"'></a>`,
	`<a>&e;</a>`,
	`<a>&amp</a>`,
	`<a>& b</a>`,
	`<a>&#;</a>`,
	`<a>&#x;</a>`,
	`<a>&#65;&#x41;&#X41;</a>`,
	`<a>&#0;</a>`,
	`<a>&#x1;</a>`,
	`<a>&#x9;&#xA;&#xD;</a>`,
	`<a>&#xD800;</a>`,
	`<a>&#xFFFE;</a>`,
	`<a>&#xFFFF;</a>`,
	`<a>&#x10FFFF;</a>`,
	`<a>&#x110000;</a>`,
	`<a>&#99999999999999999999;</a>`,
	`<a>&#x0000041;</a>`,
	"<a>\x00</a>",
	"<a>\x01</a>",
	"<a>\x7f</a>",
	"<a>\x85</a>",
	"<a>\u0085\u2028</a>",
	"<a>\xff</a>",
	"<a>\xc0\xaf</a>",
	"<a>\xed\xa0\x80</a>",
	"<a>\xef\xbf\xbe</a>",
	"<a>\xef\xbf\xbf</a>",
	"<a>\xf4\x90\x80\x80</a>",
	"<a>\r\n</a>",
	"<a>\r</a>",
	"<a>\r\r\n\n</a>",
	"<a>\t \n</a>",
	"<a>\u00a0\u3000</a>",
	"<a>x\u0301</a>",
	"<a>\u212b</a>",
	// CDATA, comments, processing instructions inside.
	`<a><![CDATA[<&>]]></a>`,
	`<a><![CDATA[]]></a>`,
	`<a><![CDATA[]]]]><![CDATA[>]]></a>`,
	"<a><![CDATA[\r\n]]></a>",
	`<a><![CDATA[x]]>y<![CDATA[z]]></a>`,
	`<a><![cdata[x]]></a>`,
	`<a><![CDATA[x</a>`,
	`<a><!-- c --></a>`,
	`<a>x<!-- c -->y</a>`,
	`<a><!-- a -- b --></a>`,
	`<a><!-- a ---></a>`,
	`<a><?pi x?></a>`,
	`<a><?pi?></a>`,
	"<a><?pi \r\n x?></a>",
	`<a><?xml version="1.0"?></a>`,
	`<a><?xml-x y?></a>`,
	`<a><!DOCTYPE b></a>`,
	`<a><!ENTITY e "x"></a>`,
	// Namespaces.
	`<a xmlns="urn:x"/>`,
	`<a xmlns=""/>`,
	`<a xmlns="urn:x"><b xmlns=""/></a>`,
	`<a xmlns="urn:x"><b xmlns="urn:x"/></a>`,
	`<a xmlns:p="urn:p"/>`,
	`<p:a xmlns:p="urn:p"><p:b/></p:a>`,
	`<p:a xmlns:p="urn:p"><b p:c="1"/></p:a>`,
	`<a xmlns:p="urn:p"><b p:c="1"/></a>`,
	`<a xmlns:p="urn:p"><p:b xmlns:p="urn:q"/></a>`,
	`<a xmlns:p="urn:p" xmlns:q="urn:p" p:x="1" q:x="2"/>`,
	`<a xmlns:p="urn:p" p:x="1" x="2"/>`,
	`<a xmlns:b="urn:b" xmlns:a="urn:a" b:x="1" a:y="2" z="3"/>`,
	`<a xmlns:b="urn:a" xmlns:a="urn:b" b:x="1" a:x="2"/>`,
	`<p:a xmlns:p="urn:p" xmlns:q="urn:q"><q:b/></p:a>`,
	`<a xmlns:p=""/>`,
	`<p:a/>`,
	`<a p:b="1"/>`,
	`<a xmlns:p="urn:p" xmlns:p="urn:q"/>`,
	`<a xmlns="urn:x" xmlns="urn:y"/>`,
	`<a xmlns:p="relative"/>`,
	`<p:a xmlns:p="relative"/>`,
	`<a xmlns="relative"/>`,
	`<a xmlns="../x"/>`,
	`<p:a xmlns:p="http://example.com/%7e"/>`,
	`<p:a xmlns:p="http://example.com/~"/>`,
	`<p:a xmlns:p="urn:a b"/>`,
	`<p:a xmlns:p="&#x20;urn:p"/>`,
	`<p:a xmlns:p="urn:&#x70;"/>`,
	`<a xmlns:xml="http://www.w3.org/XML/1998/namespace"/>`,
	`<a xmlns:xml="urn:x"/>`,
	`<a xmlns:xmlns="urn:x"/>`,
	`<a xmlns:p="http://www.w3.org/2000/xmlns/"/>`,
	`<xml:a/>`,
	`<xmlns:a/>`,
	`<a xml:lang="de"/>`,
	`<a xml:lang="de"><b xml:lang="en"/></a>`,
	`<a xml:space="preserve"> </a>`,
	`<a xml:base="http://x/"><b xml:base="y"/></a>`,
	`<a xml:id="x"/>`,
	`<a xml:foo="1"/>`,
	`<a xmlns:XML="urn:x" XML:b="1"/>`,
	`<a xmlnsx="1"/>`,
	`<a xmlns:p="urn:p"><b xmlns:p="urn:p"><p:c/></b></a>`,
	`<p:a xmlns:p="urn:p"><b xmlns:p="urn:q"><p:c/></b></p:a>`,
	`<a xmlns="urn:x"><p:b xmlns:p="urn:p"><c/></p:b></a>`,
	// Ids.
	`<a Id="x"><b Id="y"/></a>`,
	`<a Id="x"><b Id="x"/></a>`,
	`<a Id=""/>`,
	`<a ID="x" id="y" Id="z"/>`,
	`<a xmlns:p="urn:p" p:Id="x"/>`,
	`<a Id="&lt;"/>`,
	`<a Id=" x "/>`,
	// Depth and size.
	strings.Repeat("<a>", 64) + strings.Repeat("</a>", 64),
	strings.Repeat("<a>", 65) + strings.Repeat("</a>", 65),
	"<a " + strings.Repeat("b", 1000) + "=\"1\"/>",
	"<a>" + strings.Repeat("&amp;", 10000) + "</a>",
}

// libxml2Inputs returns the generated documents, the fuzz seeds and
// the signed TSL fixture.
func libxml2Inputs(t *testing.T) []xmlInput {
	var in []xmlInput
	add := func(name, s string) { in = append(in, xmlInput{name, []byte(s)}) }
	for i, s := range libxmlDocs {
		add(fmt.Sprintf("doc %d", i), s)
	}
	for i, s := range libxmlElements {
		add(fmt.Sprintf("element %d", i), s)
		add(fmt.Sprintf("element %d in a parent", i),
			`<r xmlns="urn:r" xmlns:p="urn:r:p" Id="parent" xml:lang="de">`+s+`</r>`)
		add(fmt.Sprintf("element %d in a signature", i), strings.Replace(signedDoc, `<P Id="p"/>`, `<P Id="p">`+s+`</P>`, 1))
	}
	add("signed document", signedDoc)
	b, err := os.ReadFile(filepath.Join("..", "..", "tsl", "testdata", "signed", "tsl.xml"))
	if err != nil {
		t.Fatal(err)
	}
	in = append(in, xmlInput{"signed TSL fixture", b})
	for i, s := range canonicalizeSeeds {
		add(fmt.Sprintf("fuzz seed %d", i), s)
	}
	return in
}
