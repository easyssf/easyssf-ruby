# frozen_string_literal: true

module ScimProvisioning
  # The local directory the SCIM Events are mirrored into, in memory. An application would keep
  # its own user table here. Safe for concurrent use: the events arrive on the threads of the
  # server.
  class UserDirectory
    def initialize
      @lock = Mutex.new
      @users = {}
    end

    # Stores the user, replacing the user with the same id.
    def save(user)
      @lock.synchronize { @users[user.id] = user }
    end

    # The user with the id, +nil+ if the directory has none.
    def find(id)
      @lock.synchronize { @users[id] }
    end

    # Replaces the user with what the block makes of it and returns the changed user; +nil+, and
    # the block is not called, if the directory has no such user.
    def update(id)
      @lock.synchronize do
        user = @users[id]
        user.nil? ? nil : @users[id] = yield(user)
      end
    end

    # Removes the user and returns it, +nil+ if the directory had none.
    def remove(id)
      @lock.synchronize { @users.delete(id) }
    end

    # All users, by id.
    def all
      @lock.synchronize { @users.values }.sort_by(&:id)
    end
  end
end
