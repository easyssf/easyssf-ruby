# frozen_string_literal: true

require "securerandom"

module OidcClient
  # One local session.
  class Session
    # The id in the cookie.
    attr_reader :id
    # The token the logout form has to carry.
    attr_reader :csrf
    # The logged-in user (a LoggedInUser), +nil+ before the login.
    attr_reader :user
    # When the login completed (a Time), for the revocation check; +nil+ before the login.
    attr_reader :logged_in_at
    # The LoginState while a login is in progress, +nil+ otherwise.
    attr_accessor :login

    # A session without a user, with a random id and CSRF token.
    def initialize
      @id = SecureRandom.hex(16)
      @csrf = SecureRandom.hex(16)
      @user = nil
      @logged_in_at = nil
      @login = nil
    end

    # Records the login under a fresh id; called by Sessions#log_in.
    def log_in(user, at)
      @id = SecureRandom.hex(16)
      @user = user
      @logged_in_at = at
      @login = nil
    end

    def inspect
      "#<#{self.class.name} user=#{@user&.username.inspect} sid=#{@user&.sid.inspect}>"
    end
  end
end
