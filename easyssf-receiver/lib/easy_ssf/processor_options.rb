# frozen_string_literal: true

module EasySsf
  # How a Processor processes SETs beyond verifying, de-duplicating and handling them. The
  # defaults are usable.
  #
  # +metrics+:: records what the processor does (a Metrics). Nothing by default.
  # +logger+:: where the processor logs; EasySsf.logger by default.
  # +stream_verifications+:: validates stream verification events before the handlers see them
  #                          (the +StreamVerificationCheck+ of the Python port): anything that
  #                          responds to +call+, is given the issuer of the SET and returns the
  #                          check for that issuer, or +nil+ for an issuer without a pending
  #                          verification. The check responds to +call+, is given the
  #                          EventContext and raises a RejectedError with +invalid_state+ for an
  #                          unexpected state. Verification events are accepted unchecked while
  #                          this is +nil+. See StreamVerification.
  # +understood_subject_members+:: the members of a complex subject the application interprets. A
  #                                SET whose subject has a member the transmitter declared
  #                                critical (+critical_subject_members+ of its metadata) that is
  #                                not among them is rejected as +invalid_request+, as the SSF
  #                                specification requires critical members to be interpreted by
  #                                the receiver. By default the members Subject gives access to,
  #                                EasySsf::MEMBERS.
  # +critical_subject_members+:: the +critical_subject_members+ a transmitter declares in its
  #                              metadata (the +CriticalSubjectMembers+ of the Python port):
  #                              anything that responds to +call+, is given the issuer and
  #                              returns the names, none for an unknown issuer. Nothing is
  #                              critical while this is +nil+.
  # +subject_issuers+:: the issuers a transmitter is responsible for besides its own (the
  #                     +SubjectIssuers+ of the Python port): anything that responds to +call+, is
  #                     given the issuer of the transmitter and returns the issuers, none for
  #                     none. By default, while this is +nil+, a transmitter is responsible for
  #                     its own issuer only: handlers act on the users, sessions and tokens of the
  #                     issuer of a SET, see EventContext#subject_issuers.
  # +claim_renewal+:: renews the claim of a SET at this interval in seconds while its handlers
  #                   run (JtiDedupStore#renew), so that a handler that runs longer than the lease
  #                   of the dedup store does not lose the SET to another instance; a third of
  #                   the lease is a good interval. +nil+ or zero, the default, turns renewal
  #                   off: the lease then bounds the handlers. A renewal that finds the claim
  #                   taken over stops, and the result of the handlers is not recorded, as
  #                   without renewal after the lease.
  ProcessorOptions = Data.define(
    :metrics, :logger, :stream_verifications, :understood_subject_members, :critical_subject_members,
    :subject_issuers, :claim_renewal
  ) do
    def initialize(metrics: nil, logger: nil, stream_verifications: nil, understood_subject_members: nil,
                   critical_subject_members: nil, subject_issuers: nil, claim_renewal: nil)
      understood_subject_members = Array(understood_subject_members).dup.freeze unless understood_subject_members.nil?
      super
    end
  end
end
