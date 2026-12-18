# frozen_string_literal: true

module EasySsf
  # The status of an event stream (SSF 1.0, section 8.1.2): the +stream_id+, the +status+
  # (+enabled+, +paused+ or +disabled+, see StreamStatusValue) and the +reason+ the stream has
  # that status, +nil+ if the transmitter gave none.
  StreamStatus = Data.define(:stream_id, :status, :reason) do
    def initialize(stream_id:, status:, reason: nil)
      super
    end
  end
end
