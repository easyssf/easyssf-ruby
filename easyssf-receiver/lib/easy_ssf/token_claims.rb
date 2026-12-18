# frozen_string_literal: true

module EasySsf
  # The claims of an access token or session the revocation check reads: +issuer+ (the +iss+
  # claim; a token without one is not revoked), +subject+ (the +sub+ claim), +session_id+ (the
  # +sid+ claim) and +issued_at+ (the +iat+ claim as a Time, or the time a session was
  # established; +nil+ if unknown). All are keyword arguments and +nil+ by default.
  TokenClaims = Data.define(:issuer, :subject, :session_id, :issued_at) do
    def initialize(issuer: nil, subject: nil, session_id: nil, issued_at: nil)
      super
    end
  end
end
