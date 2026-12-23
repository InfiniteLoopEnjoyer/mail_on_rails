require "nokogiri"
require "crass"

# Strict validation/sanitization for BIMI logos, applied both to logos
# fetched from remote senders (BimiIndicator) and to logos an operator
# uploads for a hosted domain (Domain#bimi_svg). SVG is a
# scripting-capable format rendered inside our webmail, so this is a
# security boundary, not a lint: the profile enforced here is the
# spirit of SVG Tiny PS (the BIMI profile) - static, self-contained
# vector art - and anything outside it is rejected rather than stripped
# (a "fixed" hostile file is still a hostile file).
#
# Rejected outright: oversize files, unparseable XML, DTDs (XXE),
# processing instructions, every SVG element that is not on the list of
# static drawing elements (so scripting, animation, interaction, raster
# and embedded content never need naming), XHTML or un-namespaced
# elements, event-handler attributes, and any reference that leaves the
# document (an href in any namespace, xml:base, url() and every other
# CSS function that is not on a short list).
#
# Names are compared as the XML parser resolved them - an element by its
# namespace URI and local name, an attribute by its local name - and CSS
# is judged from a tokenizer's reading of it, not by pattern: a prefix is
# the document's to choose (xmlns:q for the xlink namespace), and
# "u\72l(" is url( to a browser.
module MailOnRails
  class BimiSvg
    class Invalid < StandardError; end

    MAX_BYTES = 32 * 1024 # the BIMI group's recommended ceiling

    SVG_NAMESPACE = "http://www.w3.org/2000/svg".freeze
    XHTML_NAMESPACE = "http://www.w3.org/1999/xhtml".freeze
    XML_NAMESPACE = "http://www.w3.org/XML/1998/namespace".freeze

    # The SVG elements a static logo is drawn with: the SVG Tiny PS set
    # (minus use, which pulls content in by reference), and the static
    # structure, paint and filter elements exporters also write. Names are
    # case-sensitive, as XML is. feImage is absent on purpose - it loads
    # an image.
    ALLOWED_ELEMENTS = %w[
      svg g defs title desc metadata switch symbol
      path rect circle ellipse line polyline polygon
      text tspan textPath textArea
      linearGradient radialGradient stop solidColor pattern marker clipPath mask
      style
      filter feBlend feColorMatrix feComponentTransfer feComposite feConvolveMatrix feDiffuseLighting
      feDisplacementMap feDistantLight feDropShadow feFlood feFuncA feFuncB feFuncG feFuncR feGaussianBlur
      feMerge feMergeNode feMorphology feOffset fePointLight feSpecularLighting feSpotLight feTile feTurbulence
    ].to_set.freeze

    # Still named, for elements in other vocabularies (editor metadata
    # that sits in a namespace of its own is inert and stays allowed).
    FORBIDDEN_ELEMENTS = %w[
      script foreignObject image use a iframe embed object video audio
      animate animateMotion animateTransform animateColor set handler
      listener discard
    ].to_set.freeze

    # CSS functions a paint, a transform or a length is written with.
    # url() is judged on its own (internal #id only); every other function
    # - image-set(), image(), cross-fade(), element() and whatever comes
    # next - is refused, since those are how CSS names something to fetch.
    ALLOWED_CSS_FUNCTIONS = %w[
      rgb rgba hsl hsla matrix translate scale rotate skewx skewy calc var
    ].to_set.freeze

    # Attributes no renderer reads as CSS: names, labels, hooks.
    TEXT_ATTRIBUTE = /\A(?:id|class|lang|role|aria-.+|data-.+)\z/

    # The sanitized (re-serialized) SVG, or raises Invalid.
    def self.sanitize(svg)
      raise Invalid, "logo is empty" if svg.to_s.strip.empty?
      raise Invalid, "logo exceeds #{MAX_BYTES / 1024} KB" if svg.to_s.bytesize > MAX_BYTES

      doc = parse(svg)
      raise Invalid, "root element is not <svg>" unless doc.root&.name == "svg"
      raise Invalid, "DTDs are not allowed" if doc.internal_subset || doc.external_subset
      raise Invalid, "processing instructions are not allowed" if doc.xpath("//processing-instruction()").any?

      doc.root.traverse do |node|
        check_element(node) if node.element?
      end
      doc.root.to_xml
    end

    def self.valid?(svg)
      sanitize(svg)
      true
    rescue Invalid
      false
    end

    def self.parse(svg)
      Nokogiri::XML(svg.to_s) { |config| config.strict.nonet }
    rescue Nokogiri::XML::SyntaxError => e
      raise Invalid, "not well-formed XML (#{e.message.to_s.truncate(80)})"
    end

    def self.check_element(node)
      name = node.name
      case node.namespace&.href
      when SVG_NAMESPACE
        raise Invalid, "<#{name}> is not allowed" unless ALLOWED_ELEMENTS.include?(name)
      when nil, XHTML_NAMESPACE
        # A browser acts on XHTML elements wherever they appear (meta
        # refresh, img, link), and an element in no namespace is not SVG.
        raise Invalid, "<#{name}> is not an SVG element"
      else
        raise Invalid, "<#{name}> is not allowed" if FORBIDDEN_ELEMENTS.include?(name)
      end

      check_css(node.content, "<style>", at_rules: false) if name == "style"
      node.attribute_nodes.each { |attr| check_attribute(attr) }
    end

    def self.check_attribute(attr)
      full_name = [ attr.namespace&.prefix, attr.name ].compact.join(":")
      raise Invalid, "event handler attribute #{full_name} is not allowed" if attr.name.match?(/\Aon/i)
      # Whatever the prefix and whatever the namespace: href is how SVG,
      # XLink and XHTML all spell a reference.
      if attr.name == "href" && !attr.value.strip.start_with?("#")
        raise Invalid, "#{full_name} may only reference an internal #id"
      end
      # xml:base would make "#id" itself resolve against another document.
      raise Invalid, "#{full_name} is not allowed" if attr.name == "base" && attr.namespace&.href == XML_NAMESPACE

      # Presentation attributes are CSS values (fill="url(...)"), so every
      # attribute is read as CSS for its url()s; the function list is
      # applied where a renderer would read CSS at all - not to names,
      # labels and another vocabulary's attributes, where "Logo(2)" is
      # just text.
      check_css(attr.value, full_name, functions: attr.namespace.nil? && !attr.name.match?(TEXT_ATTRIBUTE))
    end

    # Every token of the CSS, into function arguments and blocks, as a
    # tokenizer reads it (so "u\72l(" is url( here too): a url() must
    # point inside the document, a function must be on the list, and a
    # <style> element holds no at-rule of any kind - no @import, no
    # @font-face.
    def self.check_css(css, where, functions: true, at_rules: true)
      check_css_values(Crass::Parser.new(css.to_s).parse_component_values, where, functions: functions, at_rules: at_rules)
    end

    def self.check_css_values(tokens, where, functions:, at_rules:)
      tokens.each do |token|
        case token[:node]
        when :url
          raise Invalid, "external url() reference in #{where}" unless token[:value].to_s.strip.start_with?("#")
        when :bad_url
          raise Invalid, "external url() reference in #{where}"
        when :at_keyword
          raise Invalid, "#{where} may not reference external content" unless at_rules
        when :function
          function = token[:name].to_s.downcase
          if function == "url"
            # url("...") with a quoted argument is a function token, not a url token.
            target = Array(token[:value]).find { |arg| arg[:node] == :string }&.dig(:value).to_s
            raise Invalid, "external url() reference in #{where}" unless target.strip.start_with?("#")
          elsif functions && !ALLOWED_CSS_FUNCTIONS.include?(function)
            raise Invalid, "#{function}() is not allowed in #{where}"
          end
          check_css_values(Array(token[:value]), where, functions: functions, at_rules: at_rules)
        when :simple_block
          check_css_values(Array(token[:value]), where, functions: functions, at_rules: at_rules)
        end
      end
    end
  end
end
