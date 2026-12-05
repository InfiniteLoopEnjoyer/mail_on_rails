# frozen_string_literal: true

# The address ranges registered to each country named in the
# login_allowed_countries setting, one CIDR per row - see
# MailOnRails::CountryNetwork. Imported from the internet registries'
# published allocation statistics; the SMTP submission and IMAP listeners
# read them to decide who may connect to a login port.
class CreateCountryNetworks < ActiveRecord::Migration[8.1]
  def change
    create_table "mail_on_rails_country_networks" do |t|
      t.string "country", limit: 2, null: false # ISO 3166-1 alpha-2, upper case
      t.string "cidr", null: false

      t.timestamps

      t.index [ "country", "cidr" ], name: "index_country_networks_on_country_and_cidr", unique: true
    end
  end
end
