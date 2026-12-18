# frozen_string_literal: true

module EasySsf
  module Internal
    # A parameter encoder for Faraday that puts the query of the URL into the request as it is
    # written: the default one decodes it, sorts the parameters and encodes them again, which a
    # URL the transmitter handed out (a poll endpoint, say) need not survive.
    RawQuery = Struct.new(:query) do
      # The query as written, whatever the parameters.
      def encode(_params)
        query
      end

      # Nothing: the query is not taken apart.
      def decode(_query)
        {}
      end
    end
  end
end
