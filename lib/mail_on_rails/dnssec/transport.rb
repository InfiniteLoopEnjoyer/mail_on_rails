# frozen_string_literal: true

require "socket"

module MailOnRails
  module Dnssec
    # Wire client for the validating stub resolver: sends queries with
    # CD (checking disabled - the upstream recursive must hand over data
    # it considers bogus, because judging it is our job) and the EDNS DO
    # bit, over UDP with TCP fallback on truncation.
    #
    # dnsruby's own resolver is not used: its select-thread transport
    # holds class-level state (hostile to the worker Ractors the servers
    # run in) and proved unreliable here. Only dnsruby's Message codec is
    # trusted. Injectable in tests - anything responding to
    # query(name, type) => Dnsruby::Message can stand in.
    class Transport
      class TempError < StandardError; end

      TIMEOUT = 5
      PORT = 53
      UDP_SIZE = 1232 # fragmentation-safe EDNS ceiling; larger answers go TCP

      # Tried only after every primary nameserver has failed a query.
      # Chain-of-trust walks ask for things ordinary stubs never see -
      # the root DNSKEY RRset in particular is a large answer some
      # forwarding stubs simply cannot serve - and with validation
      # in-process these carry no trust, so falling back to a public
      # recursive costs availability nothing and saves outbound mail
      # from deferring behind a half-capable local stub.
      FALLBACK_NAMESERVERS = [ "8.8.8.8", "1.1.1.1" ].freeze

      # Parsed once, like SenderAuth::Dns - resolv.conf changes
      # need a process restart, which container deploys do anyway.
      def self.system_nameservers
        servers = File.readlines("/etc/resolv.conf", chomp: true)
                      .filter_map { |line| line[/\Anameserver\s+(\S+)/, 1] }
        servers.empty? ? [ "127.0.0.1" ] : servers.first(3)
      rescue SystemCallError
        [ "127.0.0.1" ]
      end

      def initialize(nameservers: nil, timeout: TIMEOUT, port: PORT,
                     fallback_nameservers: FALLBACK_NAMESERVERS)
        @nameservers = nameservers || self.class.system_nameservers
        @fallbacks = (Array(fallback_nameservers) - @nameservers).freeze
        @timeout = timeout
        @port = port
      end

      # One question out, one decoded reply back (matched on id, QR bit
      # and question; truncated replies retried over TCP). Fallback
      # nameservers are consulted only once every primary has failed;
      # TempError raises when all of them have. A server that answers
      # SERVFAIL/REFUSED/etc. counts as failed, not answered - docker's
      # embedded DNS SERVFAILs some DNSSEC queries (large NSEC3 denials)
      # that the public fallbacks resolve fine, and accepting its rcode
      # as the final word turned deliverable mail into 22-hour retry
      # deaths. So does a server whose reply cannot be decoded, and one
      # whose TCP reply is cut short or is not an answer to the query.
      #
      # +deadline+ is a monotonic clock reading the query must not outlast
      # (the resolver passes the end of its time budget). Without one,
      # each exchange is still held to the timeout as a whole.
      def query(name, type, deadline: nil)
        request = build_query(name, type)
        payload = request.encode
        errors = []
        (@nameservers + @fallbacks).each do |server|
          if deadline && monotonic >= deadline
            errors << "out of time before #{server}"
            break
          end

          reply = udp_exchange(server, payload, request, window(deadline))
          reply = tcp_exchange(server, payload, request, window(deadline)) if reply.equal?(:truncated)
          rcode = reply.rcode
          return reply if rcode == Dnsruby::RCode.NOERROR || rcode == Dnsruby::RCode.NXDOMAIN

          errors << "#{server}: #{rcode}"
        rescue TempError => e
          errors << "#{server}: #{e.message}"
        rescue IO::TimeoutError, SystemCallError, SocketError, Dnsruby::DecodeError => e
          errors << "#{server}: #{e.class}"
        end
        raise TempError, "DNS lookup failed for #{name} #{type} (#{errors.join(", ")})"
      end

      private

      def build_query(name, type)
        msg = Dnsruby::Message.new(name, type)
        msg.header.rd = true
        msg.header.cd = true
        opt = Dnsruby::RR::OPT.new(UDP_SIZE)
        opt.dnssec_ok = true
        msg.add_additional(opt)
        msg
      end

      def monotonic
        Process.clock_gettime(Process::CLOCK_MONOTONIC)
      end

      # When one exchange with one server must be over: the timeout from
      # now, or the query's deadline if that comes first. A clock reading,
      # not a per-read allowance - a socket timeout restarts with every
      # read, and a reply dripped a byte at a time just inside it kept a
      # thread for days.
      def window(deadline)
        stop = monotonic + @timeout
        deadline && deadline < stop ? deadline : stop
      end

      # Arms +socket+ with what is left of the window before a blocking
      # call; nothing left is the timeout itself.
      def arm(socket, stop)
        left = stop - monotonic
        raise IO::TimeoutError, "DNS exchange timed out" unless left.positive?

        socket.timeout = left
      end

      # The reply, or :truncated when it must be re-asked over TCP. Reads
      # until the window closes (IO::TimeoutError): a datagram that is not
      # a response to this query (id and QR bit, read off the header
      # before anything else is parsed; then the question) is a stray or
      # spoofed one, and counting those out - four used to end the
      # exchange - let anyone who can send to the port fail the server
      # with four datagrams, ahead of the real reply.
      def udp_exchange(server, payload, request, stop)
        socket = UDPSocket.new(Addrinfo.ip(server).afamily)
        socket.connect(server, @port)
        socket.send(payload, 0)
        loop do
          arm(socket, stop)
          data = socket.recv(UDP_SIZE * 4)
          next unless Wire.response_to?(data, request.header.id)
          # A truncated reply is not worth decoding: all it triggers is
          # the TCP retry, whose reply is matched in full.
          return :truncated if Wire.truncated?(data)

          reply = decode(data)
          # Ours by its header, and unreadable: this server has no
          # usable answer, and waiting out the timeout will not improve
          # it.
          raise Dnsruby::DecodeError, "undecodable reply" if reply.nil?
          return reply if answers?(reply, request)
        end
      ensure
        socket&.close
      end

      def tcp_exchange(server, payload, request, stop)
        left = stop - monotonic
        raise IO::TimeoutError, "DNS exchange timed out" unless left.positive?

        Socket.tcp(server, @port, connect_timeout: left) do |socket|
          arm(socket, stop)
          socket.write([ payload.bytesize ].pack("n") + payload)
          length = read_exactly(socket, 2, stop, server).unpack1("n")
          data = read_exactly(socket, length, stop, server)
          raise TempError, "DNS TCP reply id mismatch from #{server}" unless Wire.response_to?(data, request.header.id)

          reply = decode(data)
          raise Dnsruby::DecodeError, "undecodable reply" if reply.nil?
          raise TempError, "DNS TCP reply does not answer our query (#{server})" unless answers?(reply, request)

          reply
        end
      end

      # +length+ octets off +socket+, every read armed with what is left
      # of the window.
      def read_exactly(socket, length, stop, server)
        data = +"".b
        while data.bytesize < length
          arm(socket, stop)
          data << socket.readpartial(length - data.bytesize)
        end
        data
      rescue EOFError
        raise TempError, "DNS TCP reply truncated from #{server}"
      end

      # A 16-bit id is guessable at line rate (RFC 5452 section 9): the
      # reply must also echo the question that was asked.
      def answers?(reply, request)
        asked = request.question[0]
        echoed = reply.question[0]
        !echoed.nil? && reply.question.length == 1 &&
          echoed.qtype == asked.qtype && echoed.qclass == asked.qclass &&
          echoed.qname.canonical == asked.qname.canonical
      end

      # nil for anything dnsruby cannot make a message of - it raises
      # far more than DecodeError on hostile RDATA (see Wire).
      def decode(data)
        Wire.decode(data)
      end
    end
  end
end
