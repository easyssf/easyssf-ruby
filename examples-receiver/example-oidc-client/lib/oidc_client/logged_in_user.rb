# frozen_string_literal: true

module OidcClient
  # What the application keeps of the ID token: +issuer+ (+iss+), +subject+ (+sub+), +sid+ (the
  # Keycloak session), +username+ (+preferred_username+), +email+, the +id_token+ itself for the
  # logout, and its +claims+ (a Hash with String keys), which EasySsf.subject_matches_within? compares
  # the subject of an event with.
  LoggedInUser = Data.define(:issuer, :subject, :sid, :username, :email, :id_token, :claims) do
    # Without the ID token.
    def inspect
      "#<#{self.class.name} username=#{username.inspect} subject=#{subject.inspect} sid=#{sid.inspect}>"
    end
  end
end
