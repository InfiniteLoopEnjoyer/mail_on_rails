# Reduces untrusted stylesheet text (the <style> blocks of HTML mail) to
# rules safe to re-emit inside the message iframe, so newsletters styled
# via stylesheet rules (rather than inline styles) keep their look.
# Top-level like EmailHtmlSanitizer (its only caller) and overridable the
# same way, by defining the class in the host app. EmailHtmlSanitizer
# makes one instance per message and calls #sanitize on it once per
# <style> block; an override must keep that shape.
#
# Policy, mirroring EmailHtmlSanitizer's stance on inline styles:
#   - qualified rules survive with their declarations scrubbed through
#     Loofah's CSS safelist (kills url(), expression(), position, behavior),
#     the same filter applied to style="" attributes
#   - @media survives with its rules recursively held to the same policy
#   - everything else - @import, @font-face, unknown at-rules - is dropped
#   - output is re-serialized from the Crass parse tree, never from the raw
#     text, and any chunk containing a literal "</" is dropped outright: the
#     result is embedded in a <style> element, where "</style" (including
#     one smuggled inside an attribute-selector string) would end the
#     element and turn the rest of the payload into markup
#   - a selector is written back from its tokens, escapes still escaped,
#     and only when it holds no backslash, brace, semicolon or "@" at all:
#     the parser's *unescaped* reading of "x\{\}p\{background\:url\(...\)\}y"
#     is live CSS, and that reading is what used to be emitted
#   - what is about to be returned is parsed once more and returned only
#     if it is nothing but style rules and @media rules whose declarations
#     hold no URL and no function outside Loofah's list - the output is
#     judged as the browser will read it, whatever got it there
#   - one message's stylesheets are bounded in bytes and in rules; past
#     either bound a block is dropped whole
class EmailCssSanitizer
  # "<" never occurs in a selector we'd want (the child combinator is ">"),
  # and rejecting it wholesale blocks "</style" breakouts and CDO tokens.
  # A backslash is an escape (or a stray one), and an escape is how a
  # selector spells characters that would otherwise end it; "{", "}", ";"
  # and "@" have no place in a selector outside a string, and a selector
  # that needs one inside a string is not worth the risk of being wrong
  # about where the string ends.
  UNSAFE_SELECTOR = /[<\\{};@]/
  # @media preludes legitimately use "<" in range syntax ((400px <= width)),
  # so only the element-terminating sequence is refused there - but an
  # escape, a brace or a semicolon has no more business in a media query
  # than in a selector.
  UNSAFE_CSS = %r{</}
  UNSAFE_MEDIA_PRELUDE = %r{</|[\\{};@]}

  # Bounds for one message's stylesheets (one sanitizer instance). Parsing
  # and scrubbing cost about 10 microseconds of CPU per byte and half a
  # millisecond per rule (measured: 255 KiB of small rules took 3.4 s, on
  # every view of the message). Real newsletters carry 5 to 50 KiB of
  # embedded CSS and a few hundred rules - Gmail ignores a <style> block
  # past 16 KiB, so senders keep them small - which leaves these several
  # times above legitimate mail and about a second of work at worst.
  MAX_BYTES = 128 * 1024
  MAX_RULES = 2_000

  # Declaration tokens the output may never contain, whatever produced it.
  URLISH_NODES = %i[url bad_url bad_string].freeze

  def self.sanitize(css)
    new.sanitize(css)
  end

  def initialize
    @bytes_left = MAX_BYTES
    @rules_left = MAX_RULES
  end

  # The scrubbed stylesheet, or "" when nothing survives or the block is
  # past this instance's remaining byte or rule budget.
  def sanitize(css)
    css = css.to_s
    return "" if css.strip.empty?
    return "" if css.bytesize > @bytes_left || @rules_left <= 0

    @bytes_left -= css.bytesize
    sanitized = catch(:over_rule_budget) { rules(Crass.parse(css)).join("\n") }
    sanitized && verified?(sanitized) ? sanitized : ""
  end

  private

  def rules(nodes)
    nodes.filter_map do |node|
      case node[:node]
      when :style_rule
        style_rule(node)
      when :at_rule
        media_rule(node) if node[:name].to_s.casecmp?("media")
      end
    end
  end

  def style_rule(rule)
    # Counted whether or not the rule survives: the work is per rule read.
    throw :over_rule_budget, nil if (@rules_left -= 1).negative?

    # From the tokens, not rule[:selector][:value]: the value is the
    # selector with its escapes resolved, and writing that back turns an
    # escaped "\{" into a real brace.
    selector = Crass::Parser.stringify(rule[:selector][:tokens], exclude_comments: true).strip
    return if selector.empty? || selector.match?(UNSAFE_SELECTOR)

    # The declarations were parsed by Crass already; stringify re-serializes
    # only those parsed nodes, then Loofah applies its property/keyword
    # safelist - the exact filter inline style="" attributes go through.
    declarations = Loofah::HTML5::Scrub.scrub_css(Crass::Parser.stringify(rule[:children]))
    return if declarations.empty? || declarations.match?(UNSAFE_CSS)

    "#{selector} { #{declarations} }"
  end

  def media_rule(rule)
    prelude = Crass::Parser.stringify(rule[:prelude], exclude_comments: true).strip
    return if prelude.empty? || prelude.match?(UNSAFE_MEDIA_PRELUDE)

    inner = rules(Crass::Parser.parse_rules(rule[:block] || []))
    return if inner.empty?

    "@media #{prelude} {\n#{inner.join("\n")}\n}"
  end

  # The backstop: the text about to be returned, read back the way a
  # browser will read it. Anything but style rules and @media rules, or a
  # declaration with a URL or an unlisted function in it, means some step
  # above was wrong about what it wrote - and then nothing is returned.
  def verified?(css)
    css.empty? || !css.match?(UNSAFE_CSS) && rules_verified?(Crass.parse(css))
  end

  def rules_verified?(nodes)
    nodes.all? do |node|
      case node[:node]
      when :whitespace then true
      when :style_rule then declarations_verified?(node[:children])
      when :at_rule
        node[:name].to_s.casecmp?("media") && rules_verified?(Crass::Parser.parse_rules(node[:block] || []))
      else false
      end
    end
  end

  def declarations_verified?(children)
    children.all? do |child|
      case child[:node]
      when :whitespace, :semicolon then true
      when :property then values_verified?(child[:children])
      else false
      end
    end
  end

  # Functions are checked where Loofah checks them, at the top level of a
  # value (none on its list takes an image or a URL as an argument); a URL
  # token is refused at any depth.
  def values_verified?(tokens, top_level: true)
    tokens.all? do |token|
      case token[:node]
      when *URLISH_NODES then false
      when :function
        (!top_level || Loofah::HTML5::SafeList::ALLOWED_CSS_FUNCTIONS.include?(token[:name].to_s.downcase)) &&
          values_verified?(Array(token[:value]), top_level: false)
      when :simple_block then values_verified?(Array(token[:value]), top_level: false)
      else true
      end
    end
  end
end
