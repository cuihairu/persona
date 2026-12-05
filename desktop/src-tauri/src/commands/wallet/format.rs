use super::*;

pub(crate) fn parse_network(network_str: &str) -> std::result::Result<BlockchainNetwork, String> {
    match network_str.to_lowercase().as_str() {
        "bitcoin" | "btc" => Ok(BlockchainNetwork::Bitcoin),
        "ethereum" | "eth" => Ok(BlockchainNetwork::Ethereum),
        "solana" | "sol" => Ok(BlockchainNetwork::Solana),
        "bitcoin-cash" | "bitcoin cash" | "bitcoincash" | "bch" => {
            Ok(BlockchainNetwork::BitcoinCash)
        }
        "litecoin" | "ltc" => Ok(BlockchainNetwork::Litecoin),
        "dogecoin" | "doge" => Ok(BlockchainNetwork::Dogecoin),
        "polygon" | "matic" => Ok(BlockchainNetwork::Polygon),
        "arbitrum" | "arb" => Ok(BlockchainNetwork::Arbitrum),
        "optimism" | "op" => Ok(BlockchainNetwork::Optimism),
        "binance" | "bsc" | "bnb" | "binance smart chain" => {
            Ok(BlockchainNetwork::BinanceSmartChain)
        }
        other => Ok(BlockchainNetwork::Custom(other.to_string())),
    }
}

pub(crate) fn serialize_wallet_address(
    addr: persona_core::models::wallet::WalletAddress,
) -> SerializableWalletAddress {
    SerializableWalletAddress {
        address: addr.address,
        address_type: match addr.address_type {
            persona_core::models::wallet::AddressType::P2PKH => "P2PKH".to_string(),
            persona_core::models::wallet::AddressType::P2SH => "P2SH".to_string(),
            persona_core::models::wallet::AddressType::P2WPKH => "P2WPKH".to_string(),
            persona_core::models::wallet::AddressType::P2TR => "P2TR".to_string(),
            persona_core::models::wallet::AddressType::Ethereum => "ETH".to_string(),
            persona_core::models::wallet::AddressType::Solana => "SOL".to_string(),
            persona_core::models::wallet::AddressType::Custom(name) => name,
        },
        index: addr.index,
        used: addr.used,
        balance: addr.balance.unwrap_or_else(|| "-".to_string()),
        derivation_path: addr.derivation_path,
    }
}

pub(crate) fn serialize_wallet_summary(wallet: &CryptoWallet) -> SerializableWallet {
    SerializableWallet {
        id: wallet.id.to_string(),
        name: wallet.name.clone(),
        network: wallet.network.to_string(),
        wallet_type: format!("{:?}", wallet.wallet_type),
        balance: "-".to_string(),
        address_count: wallet.addresses.len(),
        watch_only: wallet.watch_only,
        security_level: wallet.security_level.to_string(),
        created_at: wallet.created_at.to_rfc3339(),
        updated_at: wallet.updated_at.to_rfc3339(),
    }
}
