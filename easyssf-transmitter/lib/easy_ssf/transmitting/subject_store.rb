# frozen_string_literal: true

require "json"

module EasySsf
  # The transmitter, see <tt>easy_ssf/transmitting.rb</tt>.
  module Transmitting
    # Keeps which stream follows or leaves out which subject (SSF 1.0, section 8.1.3). A duck
    # type; InMemorySubjectStore keeps them for one process.
    module SubjectStore
      # The receiver wants the events of the subject (section 8.1.3.2).
      def add(issuer, stream_id, subject)
        raise NotImplementedError, "#{self.class.name} does not implement add(issuer, stream_id, subject)"
      end

      # The receiver wants no events of the subject (section 8.1.3.3).
      def remove(issuer, stream_id, subject)
        raise NotImplementedError, "#{self.class.name} does not implement remove(issuer, stream_id, subject)"
      end

      # Whether one of the subjects with these keys (Transmitting.subject_key) was added.
      def added?(issuer, stream_id, keys)
        raise NotImplementedError, "#{self.class.name} does not implement added?(issuer, stream_id, keys)"
      end

      # Whether one of the subjects with these keys was removed.
      def removed?(issuer, stream_id, keys)
        raise NotImplementedError, "#{self.class.name} does not implement removed?(issuer, stream_id, keys)"
      end

      # Forgets the subjects of a stream.
      def delete(issuer, stream_id)
        raise NotImplementedError, "#{self.class.name} does not implement delete(issuer, stream_id)"
      end
    end

    # A complex subject has seven members at most (SSF 1.0, section 3.2); a made up one with more
    # is matched as a whole and by each member, and not by every combination of them.
    MAX_COMPLEX_MEMBERS = 8

    class << self
      # What a subject is compared by: its JSON with the members in order, so that two subjects
      # with the same members are the same subject whatever order they were written in.
      def subject_key(subject)
        JSON.generate(Internal.sorted(subject))
      end

      # What a receiver may have registered that is the subject of an event (SSF 1.0, section
      # 8.1.3.1): the subject itself, and for a complex subject each of its members by itself and
      # every complex subject of some of its members, as "all members named in the registration
      # match" is found from the side of the event.
      def matching_subjects(subject)
        matching = [subject]
        return matching unless subject["format"] == Format::COMPLEX

        members = subject.select { |name, member| !Claims.blank?(name) && member.is_a?(Hash) }.to_a
        return matching + members.map(&:last) if members.length > MAX_COMPLEX_MEMBERS

        (1...(1 << members.length)).each do |combination|
          chosen = members.each_index.select { |index| combination.anybits?(1 << index) }.map { |index| members[index] }
          matching << chosen.first.last if chosen.length == 1
          matching << { "format" => Format::COMPLEX }.merge(chosen.to_h) if chosen.length < members.length
        end
        matching
      end

      # A subject matcher: a +uri+ subject without a path stands for every +uri+ subject under
      # it, the origin (a scheme and an authority) as the subject of a trust domain is written
      # (<tt>wimse://trust.example.com</tt> for
      # <tt>wimse://trust.example.com/workload/payment</tt>), with and without a slash at its
      # end. Nothing stands for a subject of another format, a URI without an authority, or one
      # that is an origin itself; a path prefix stands for nothing, and a +uri+ member of a
      # complex subject is not looked at. Called with the subject, or passed on as
      # <tt>Transmitting.method(:uri_origin_matcher)</tt>.
      def uri_origin_matcher(subject)
        value = subject["uri"]
        return [] unless subject["format"] == Format::URI && value.is_a?(String)

        # as written, not normalized: a receiver registered the text
        origin, path = %r{\A([A-Za-z][A-Za-z0-9+.-]*://[^/?#]+)([^?#]*)}.match(value)&.captures
        return [] if origin.nil? || ["", "/"].include?(path)

        [Subjects.uri(origin), Subjects.uri("#{origin}/")]
      end

      # A subject matcher for which a subject stands for another if it does for one of the given
      # ones.
      def any_subject_matcher(*matchers)
        ->(subject) { matchers.flatten.flat_map { |matcher| Array(matcher.call(subject)) } }
      end
    end
  end

  # Helpers of the library, not API.
  module Internal
    # A parsed JSON value with the members of its objects in the order of their names.
    def self.sorted(value)
      case value
      when Hash then value.sort_by { |name, _| name.to_s }.to_h { |name, member| [name.to_s, sorted(member)] }
      when Array then value.map { |element| sorted(element) }
      else value
      end
    end
  end
end
