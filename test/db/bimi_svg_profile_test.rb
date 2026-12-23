# frozen_string_literal: true

require_relative "test_helper"

# 2026-12-22 audit (pipeline, Info): BimiSvg matched element names against
# a denylist, href attributes by their prefix and CSS by regex, so it
# accepted an xlink:href under another prefix, "u\72l(" and image-set() in
# a style, "@\69mport", and XHTML-namespace meta/img/link. It now compares
# namespace URIs, allows only listed SVG elements, and reads CSS through a
# tokenizer.
class BimiSvgProfileTest < Minitest::Test
  Svg = MailOnRails::BimiSvg
  NS = 'xmlns="http://www.w3.org/2000/svg"'
  XLINK = "http://www.w3.org/1999/xlink"

  def assert_rejected(svg, reason = nil)
    error = assert_raises(Svg::Invalid, svg) { Svg.sanitize(svg) }
    assert_match(reason, error.message, svg) if reason
  end

  test "an external href is refused whatever prefix its namespace was given" do
    assert_rejected %(<svg #{NS} xmlns:q="#{XLINK}"><linearGradient id="g" q:href="https://evil.test/g.svg#a"/></svg>),
                    /q:href may only reference an internal #id/
    assert_rejected %(<svg #{NS}><linearGradient id="g" href="//evil.test/g.svg#a"/></svg>), /internal #id/
    assert_rejected %(<svg #{NS} xmlns:z="urn:x-anything"><g z:href="https://evil.test/"/></svg>), /internal #id/
  end

  test "an internal href is fine under any prefix" do
    svg = %(<svg #{NS} xmlns:q="#{XLINK}"><defs><linearGradient id="a"/><linearGradient id="b" q:href="#a"/></defs>) +
          %(<rect fill="url(#b)" width="9" height="9"/></svg>)

    assert Svg.valid?(svg)
  end

  test "xml:base is refused: it would re-aim every internal reference" do
    assert_rejected %(<svg #{NS} xml:base="https://evil.test/a.svg"><rect fill="url(#p)"/></svg>), /xml:base is not allowed/
  end

  test "only listed SVG elements are allowed" do
    assert_rejected %(<svg #{NS}><SCRIPT>alert(1)</SCRIPT></svg>), /<SCRIPT> is not allowed/
    assert_rejected %(<svg #{NS}><feImage href="#x"/></svg>), /<feImage> is not allowed/
    assert_rejected %(<svg #{NS}><set attributeName="x" to="1"/></svg>)
    assert_rejected %(<svg #{NS}><font/></svg>)
    assert_rejected %(<svg #{NS}><somethingNew/></svg>)
  end

  test "XHTML and un-namespaced elements are refused" do
    xhtml = 'xmlns:h="http://www.w3.org/1999/xhtml"'
    assert_rejected %(<svg #{NS}><h:meta #{xhtml} http-equiv="refresh" content="0;url=https://evil.test/"/></svg>), /not an SVG element/
    assert_rejected %(<svg #{NS}><h:img #{xhtml} src="https://evil.test/t.png"/></svg>), /not an SVG element/
    assert_rejected %(<svg #{NS}><h:link #{xhtml} rel="stylesheet" href="#x"/></svg>), /not an SVG element/
    assert_rejected %(<svg #{NS}><g xmlns=""><rect/></g></svg>), /not an SVG element/
    assert_rejected %(<svg viewBox="0 0 1 1"><rect/></svg>), /not an SVG element/
  end

  test "CSS is judged as a browser reads it: escapes, quoted urls and other loaders" do
    assert_rejected %(<svg #{NS}><rect style="fill:u\\72l(https://evil.test/t.svg#p)"/></svg>), /external url\(\)/
    assert_rejected %(<svg #{NS}><rect fill="u\\72l(https://evil.test/t.svg#p)"/></svg>), /external url\(\)/
    assert_rejected %(<svg #{NS}><rect style='fill:url("https://evil.test/p")'/></svg>), /external url\(\)/
    assert_rejected %(<svg #{NS}><rect style="background-image:image-set('https://evil.test/t.png' 1x)"/></svg>),
                    /image-set\(\) is not allowed/
    assert_rejected %(<svg #{NS}><rect mask="image-set('https://evil.test/t.png' 1x)"/></svg>), /image-set\(\) is not allowed/
    assert_rejected %(<svg #{NS}><style>rect{fill:url(https://evil.test/x)}</style><rect/></svg>), /external url\(\)/
    assert_rejected %(<svg #{NS}><style>rect{a:cross-fade(url(#a), url(#b))}</style></svg>), /cross-fade\(\) is not allowed/
  end

  test "a style element holds no at-rule, however it is spelled" do
    assert_rejected %(<svg #{NS}><style>@\\69mport 'https://evil.test/t.css';</style></svg>), /may not reference external content/
    assert_rejected %(<svg #{NS}><style>@import "https://evil.test/x.css";</style></svg>)
    assert_rejected %(<svg #{NS}><style>@font-face{font-family:f;src:local(x)}</style></svg>)
  end

  test "ordinary static logos still pass, styles, gradients, transforms and editor metadata included" do
    logos = [
      %(<svg #{NS} version="1.2" baseProfile="tiny-ps" viewBox="0 0 10 10"><title>Brand</title>) +
        %(<circle cx="5" cy="5" r="4" fill="#c00"/></svg>),
      %(<svg #{NS}><defs><linearGradient id="g"><stop offset="0" stop-color="rgb(255, 0, 0)"/></linearGradient></defs>) +
        %(<rect fill="url(#g)" transform="translate(1 2) rotate(45) scale(0.5) matrix(1 0 0 1 0 0)"/></svg>),
      %(<svg #{NS}><style>.a{fill:#c00;stroke:rgba(0,0,0,.5)} .b{fill:url(#g)}</style><path class="a" d="M0 0L9 9z"/></svg>),
      %(<svg #{NS}><rect style="fill: url('#g'); stroke-width: calc(1px + 1px)"/></svg>),
      %(<svg #{NS}><g id="Layer_1" data-name="Layer 1 (copy)" aria-label="ACME(tm) logo"><path d="M0 0h9v9z"/></g></svg>),
      %(<svg #{NS} xmlns:inkscape="http://www.inkscape.org/namespaces/inkscape" ) +
        %(xmlns:sodipodi="http://sodipodi.sourceforge.net/DTD/sodipodi-0.dtd"><sodipodi:namedview pagecolor="#ffffff"/>) +
        %(<g inkscape:label="Layer(1)"><clipPath id="c"><rect width="5" height="5"/></clipPath>) +
        %(<circle clip-path="url(#c)" r="4"/></g></svg>)
    ]

    logos.each { |svg| assert Svg.valid?(svg), "must pass: #{svg}" }
  end

  test "what the earlier profile refused is still refused" do
    assert_rejected %(<svg #{NS}><script>alert(1)</script></svg>)
    assert_rejected %(<svg #{NS} onload="alert(1)"/>)
    assert_rejected %(<svg #{NS}><image href="https://evil.test/x.png"/></svg>)
    assert_rejected %(<svg #{NS} xmlns:xlink="#{XLINK}"><use xlink:href="#a"/></svg>)
    assert_rejected %(<svg #{NS}><foreignObject><body xmlns="http://www.w3.org/1999/xhtml"/></foreignObject></svg>)
    assert_rejected %(<svg #{NS}><rect><animate attributeName="x" from="0" to="9"/></rect></svg>)
    assert_rejected %(<svg #{NS} xmlns:x="urn:x"><x:script>1</x:script></svg>)
  end
end
