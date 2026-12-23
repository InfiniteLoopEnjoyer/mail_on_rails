# What a zip archive says about itself in its end-of-central-directory
# record, read without unpacking anything. The report parsers
# (DmarcReportParser, TlsRptReportParser) ask this before handing an
# attachment to rubyzip: Zip::File.open_buffer parses every
# central-directory entry up front, so an archive declaring 60,000
# entries cost seconds of CPU before a check on zip.entries could run.
module MailOnRails
  module ZipDirectory
    EOCD_SIGNATURE = "PK\x05\x06".b
    EOCD_BYTES = 22
    # The record sits at the end, before an archive comment of up to
    # 65,535 bytes. rubyzip searches the same window (plus the Zip64
    # locator's 20 bytes) for the last signature, so both read the same
    # record.
    SEARCH_BYTES = 65_535 + EOCD_BYTES + 20

    # The number of entries the archive declares; nil when there is no
    # complete record, or when it defers to a Zip64 record (any field at
    # its all-ones marker) - a report is one small file and has no use
    # for Zip64, whose entry count is 64 bits wide.
    def self.entry_count(bytes)
      bytes = bytes.to_s.b
      tail = bytes.byteslice(-[ bytes.bytesize, SEARCH_BYTES ].min, SEARCH_BYTES)
      at = tail.rindex(EOCD_SIGNATURE)
      record = tail.byteslice(at, EOCD_BYTES) if at
      return nil unless record && record.bytesize == EOCD_BYTES

      _, disk, directory_disk, entries_on_disk, entries, directory_bytes, directory_offset = record.unpack("VvvvvVV")
      return nil if [ disk, directory_disk, entries_on_disk, entries ].include?(0xFFFF)
      return nil if directory_bytes == 0xFFFFFFFF || directory_offset == 0xFFFFFFFF

      entries
    end
  end
end
