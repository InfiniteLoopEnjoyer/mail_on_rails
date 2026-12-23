require "net/http"
require "delegate"

# A ceiling on the bytes one Net::HTTP connection will read, headers
# included. Net::HTTP reads the status line and every header line with an
# unlimited readline, so a body cap alone (MtaStsPolicy, BimiFetcher) left
# a server free to send one endless header line, or header lines without
# end, into the worker's memory. Both fetchers talk to hosts a stranger
# names in DNS.
#
#   http = Net::HTTP.new(host, 443)
#   MailOnRails::HttpReadCap.apply(http, MAX_BODY + HttpReadCap::HEADER_BYTES)
#   http.request_get(path) { |response| ... }
#
# Net::HTTP has no setting for this, so the cap sits where the bytes come
# in: once the connection is up, the socket inside its Net::BufferedIO is
# replaced by a delegator that counts what read_nonblock returns. Reading
# stops within one buffer (16 KiB) of the limit.
module MailOnRails
  module HttpReadCap
    # More than any honest response's header block: servers refuse
    # request headers past 8 KiB a line, and a CDN's response headers
    # run to a few KiB in all.
    HEADER_BYTES = 32 * 1024

    # An IOError so that Net::HTTP and the fetchers' own rescues treat it
    # as the failed transfer it is.
    class Exceeded < IOError; end

    class CountingIO < SimpleDelegator
      def initialize(io, limit)
        super(io)
        @limit = limit
        @count = 0
      end

      def read_nonblock(*args, **options)
        result = __getobj__.read_nonblock(*args, **options)
        if result.is_a?(String)
          @count += result.bytesize
          raise Exceeded, "response larger than #{@limit} bytes" if @count > @limit
        end
        result
      end
    end

    # Call before the connection is opened; every connection +http+ makes
    # afterwards reads at most +limit+ bytes.
    def self.apply(http, limit)
      http.instance_variable_set(:@read_cap, limit)
      http.extend(self)
    end

    private

    def connect
      super
      @socket.instance_variable_set(:@io, CountingIO.new(@socket.io, @read_cap))
    end
  end
end
