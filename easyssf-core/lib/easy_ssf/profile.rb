# frozen_string_literal: true

module EasySsf
  # The version of the protocol a receiver and a transmitter speak with each other: what the
  # transmitter metadata, a stream configuration and a SET look like.
  class Profile < Enum
    # OpenID Shared Signals Framework 1.0.
    SSF_1_0 = value("ssf-1.0")
    # The legacy profile of the drafts that were published as the Shared Signals and Events
    # Framework (SSE), with CAEP events. Receivers that were built against it and never moved on
    # need it: Apple Business Manager and Apple School Manager do.
    #
    # What differs from SSF 1.0: the transmitter metadata is at
    # <tt>/.well-known/sse-configuration</tt> and has neither +spec_version+, +status_endpoint+,
    # +authorization_schemes+ nor +default_subjects+; the delivery methods are named by
    # DeliveryMethod#legacy_uri; and a SET has no +sub_id+ and no +txn+, but a +subject+ in each
    # of its events.
    SSE_CAEP = value("sse-caep")
  end
end
