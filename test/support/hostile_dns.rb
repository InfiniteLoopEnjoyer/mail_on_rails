# frozen_string_literal: true

require "socket"

# Loopback nameservers that misbehave at the transport level, for the DNS
# clients' deadline and fail-over tests. Codec-free: each works on the raw
# query bytes (the id is the first two octets, the flags the next two), so
# the Resolv-based client and the dnsruby-based one share it.
module HostileDns
  QR = 0x80
  TC = 0x02

  # The query as a response with no records: id and question echoed, QR
  # set, plus +flags+ in the same octet.
  def self.answer(query, flags: 0)
    reply = query.b.dup
    reply.setbyte(2, reply.getbyte(2) | QR | flags)
    reply
  end

  class Server
    attr_reader :port, :udp_queries, :tcp_queries

    # +udp+ maps a query to the datagrams to send back (bytes, or
    # [delay, bytes] pairs); +tcp+ gets the accepted connection and the
    # query read from it. Without +tcp+ nothing listens on TCP.
    def initialize(ip: "127.0.0.1", port: 0, udp: nil, tcp: nil)
      @udp_block = udp
      @tcp_block = tcp
      @udp_queries = 0
      @tcp_queries = 0
      @udp, @tcp = bind(ip, port, tcp)
      @port = @udp.addr[1]
      @threads = [ Thread.new { udp_loop } ]
      @threads << Thread.new { tcp_loop } if @tcp
    end

    def close
      @threads.each(&:kill)
      @udp.close
      @tcp&.close
    end

    private

    # UDP and TCP port numbers are separate namespaces: retry until one
    # number is free in both.
    def bind(ip, port, tcp)
      attempts = 0
      begin
        udp = UDPSocket.new
        udp.bind(ip, port)
        [ udp, tcp ? TCPServer.new(ip, udp.addr[1]) : nil ]
      rescue Errno::EADDRINUSE
        udp.close
        raise if port != 0 || (attempts += 1) >= 10

        retry
      end
    end

    def udp_loop
      loop do
        query, from = @udp.recvfrom(4096)
        @udp_queries += 1
        Array(@udp_block&.call(query)).each do |datagram|
          delay, bytes = datagram.is_a?(Array) ? datagram : [ 0, datagram ]
          sleep delay if delay.positive?
          @udp.send(bytes, 0, from[3], from[1])
        end
      end
    rescue IOError
      nil
    end

    def tcp_loop
      loop do
        connection = @tcp.accept
        @tcp_queries += 1
        Thread.new(connection) do |conn|
          length = conn.read(2)&.unpack1("n")
          @tcp_block.call(conn, length ? conn.read(length) : nil)
        rescue IOError, SystemCallError
          nil
        ensure
          conn.close unless conn.closed?
        end
      end
    rescue IOError
      nil
    end
  end

  # Says "truncated" over UDP, then drips a 60,000-octet reply over TCP
  # one octet at a time, each inside the client's socket timeout.
  def self.dripper(every:)
    Server.new(
      udp: ->(query) { answer(query, flags: TC) },
      tcp: lambda do |conn, _query|
        conn.write([ 60_000 ].pack("n"))
        loop do
          conn.write("\x00")
          sleep every
        end
      end
    )
  end
end
