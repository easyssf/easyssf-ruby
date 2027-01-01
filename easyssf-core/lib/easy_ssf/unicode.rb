# frozen_string_literal: true

module EasySsf
  # Text that is Unicode and text that is not.
  #
  # JSON can name a surrogate without its pair, the escape of the code unit D800 alone: RFC 8259,
  # section 8.2 calls the behaviour for such text unpredictable. The json gem refuses it from
  # version 2.10 on and hands it on before, as a String that is no valid UTF-8. Such text can be
  # neither stored nor sent back as it came. The verifier refuses a SET that holds one; the
  # functions here say whether a text or a parsed JSON value is Unicode and make a text storable.
  module Unicode
    # U+FFFD, what stands for a character that could not be kept.
    REPLACEMENT_CHARACTER = "�"

    # An escaped backslash, which is kept, a pair of escaped surrogates, which is kept, or the
    # escape of one surrogate alone.
    SURROGATE_ESCAPES = /\\\\|\\u[dD][89abAB]\h{2}\\u[dD][c-fC-F]\h{2}|\\u[dD][89a-fA-F]\h{2}/
    private_constant :SURROGATE_ESCAPES

    module_function

    # Whether the text is Unicode: valid in its encoding, so no surrogate without its pair and no
    # bytes that are no character. Text in a binary encoding is read as UTF-8.
    def well_formed?(text)
      return text.valid_encoding? unless text.encoding == Encoding::BINARY

      text.dup.force_encoding(Encoding::UTF_8).valid_encoding?
    end

    # Whether every text of a parsed JSON value is Unicode (well_formed?): a String, the names
    # and values of the members of an object, the elements of an array, however deep.
    def unicode?(value)
      case value
      when String then well_formed?(value)
      when Hash then value.all? { |name, member| unicode?(name) && unicode?(member) }
      when Array then value.all? { |element| unicode?(element) }
      else true
      end
    end

    # A JSON document with every escape of a surrogate that has no pair (<tt>\uD800</tt> alone)
    # written as the escape of U+FFFD, so that the json gem reads the rest of it: from version
    # 2.10 on it refuses a document with such an escape as a whole. The text that held one is
    # another text afterwards, which is for the caller to mind.
    def without_lone_surrogates(json)
      json.gsub(SURROGATE_ESCAPES) { |escape| escape.length == 6 ? "\\uFFFD" : escape }
    end

    # The text with U+0000 and everything that is not Unicode replaced by U+FFFD, for a log, an
    # error description or a database column: PostgreSQL keeps U+0000 in no text column and a
    # surrogate cannot be encoded.
    def storable(text)
      text = text.dup.force_encoding(Encoding::UTF_8) if text.encoding == Encoding::BINARY
      text.scrub(REPLACEMENT_CHARACTER).tr("\u0000", REPLACEMENT_CHARACTER)
    end
  end
end
