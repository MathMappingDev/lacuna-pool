use crate::constants::TOKEN_METADATA_PROGRAM_ID;
use crate::error::LacunaError;
use crate::state::FreezeAllow;
use anchor_lang::prelude::*;
use anchor_spl::token_interface::Mint;
use spl_token_2022::extension::{BaseStateWithExtensions, ExtensionType, StateWithExtensions};
use spl_token_2022::state::Mint as SplMint;

/// Token-2022 types that let an issuer freeze, close, hook, or otherwise seize notes.
/// 26 is Pausable; this crate's ExtensionType enum may predate that variant.
const BLOCKED_EXTENSIONS: &[u16] = &[
    ExtensionType::MintCloseAuthority as u16,
    ExtensionType::ConfidentialTransferMint as u16,
    ExtensionType::DefaultAccountState as u16,
    ExtensionType::NonTransferable as u16,
    ExtensionType::PermanentDelegate as u16,
    ExtensionType::TransferHook as u16,
    ExtensionType::InterestBearingConfig as u16,
    26,
];

pub fn assert_mint_safe(mint: &InterfaceAccount<Mint>) -> Result<()> {
    let info = mint.to_account_info();
    if info.owner == &anchor_spl::token::ID {
        return Ok(());
    }
    require!(
        info.owner == &anchor_spl::token_2022::ID,
        LacunaError::BadMint
    );
    let data = info.try_borrow_data()?;
    let parsed = StateWithExtensions::<SplMint>::unpack(&data).map_err(|_| error!(LacunaError::BadMint))?;
    let types = parsed
        .get_extension_types()
        .map_err(|_| error!(LacunaError::BadMint))?;
    for ext in types {
        require!(
            !BLOCKED_EXTENSIONS.contains(&(ext as u16)),
            LacunaError::BadMint
        );
    }
    reject_unknown_blocked(&data)
}

/// Classic SPL freeze_authority is not a Token-2022 extension. Reject it unless the owner
/// listed this mint. An allowlisted issuer can still freeze the vault and lock notes.
pub fn master_edition_pda(mint: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(
        &[
            b"metadata",
            TOKEN_METADATA_PROGRAM_ID.as_ref(),
            mint.as_ref(),
            b"edition",
        ],
        &TOKEN_METADATA_PROGRAM_ID,
    )
    .0
}

/// Supply-1 NFTs may keep a mint authority only when it is the Metaplex Master Edition PDA.
pub fn assert_nft_mint_authority(mint: &InterfaceAccount<Mint>) -> Result<()> {
    if mint.mint_authority.is_none() {
        return Ok(());
    }
    require_keys_eq!(
        mint.mint_authority.unwrap(),
        master_edition_pda(&mint.key()),
        LacunaError::BadMint
    );
    Ok(())
}

pub fn assert_freeze_allowed(
    mint: &InterfaceAccount<Mint>,
    allow: Option<&Account<FreezeAllow>>,
) -> Result<()> {
    if mint.freeze_authority.is_none() {
        return Ok(());
    }
    if mint.freeze_authority.unwrap() == master_edition_pda(&mint.key()) {
        return Ok(());
    }
    let allow = allow.ok_or_else(|| error!(LacunaError::BadMint))?;
    require!(allow.mint == mint.key(), LacunaError::BadMint);
    let (expected, _) = Pubkey::find_program_address(
        &[crate::constants::SEED_FREEZE, mint.key().as_ref()],
        &crate::ID,
    );
    require_keys_eq!(allow.key(), expected, LacunaError::BadMint);
    Ok(())
}

pub fn assert_freeze_remaining(mint: &InterfaceAccount<Mint>, remaining: &[AccountInfo]) -> Result<()> {
    if mint.freeze_authority.is_none() {
        return Ok(());
    }
    if mint.freeze_authority.unwrap() == master_edition_pda(&mint.key()) {
        return Ok(());
    }
    let (expected, _) = Pubkey::find_program_address(
        &[crate::constants::SEED_FREEZE, mint.key().as_ref()],
        &crate::ID,
    );
    let listed = remaining.iter().any(|account| {
        account.key == &expected
            && account.owner == &crate::ID
            && account.data_len() >= FreezeAllow::SIZE
    });
    require!(listed, LacunaError::BadMint);
    Ok(())
}

/// Swap hop and refund cannot price a withheld transfer fee. Refuse those mints for swaps only.
pub fn assert_mint_no_transfer_fee(mint: &InterfaceAccount<Mint>) -> Result<()> {
    let info = mint.to_account_info();
    if info.owner == &anchor_spl::token::ID {
        return Ok(());
    }
    require!(
        info.owner == &anchor_spl::token_2022::ID,
        LacunaError::BadMint
    );
    let data = info.try_borrow_data()?;
    let parsed = StateWithExtensions::<SplMint>::unpack(&data).map_err(|_| error!(LacunaError::BadMint))?;
    let types = parsed
        .get_extension_types()
        .map_err(|_| error!(LacunaError::BadMint))?;
    for ext in types {
        require!(
            ext != ExtensionType::TransferFeeConfig,
            LacunaError::FeeOnTransfer
        );
    }
    Ok(())
}

/// Newer Token-2022 builds can add Pausable (26) after this crate's enum.
fn reject_unknown_blocked(data: &[u8]) -> Result<()> {
    const TLV: usize = 166;
    if data.len() < TLV {
        return Ok(());
    }
    let mut offset = TLV;
    while offset.saturating_add(4) <= data.len() {
        let ext_type = u16::from_le_bytes(data[offset..offset + 2].try_into().unwrap());
        let ext_len = u16::from_le_bytes(data[offset + 2..offset + 4].try_into().unwrap()) as usize;
        if ext_type == 0 {
            break;
        }
        require!(
            !BLOCKED_EXTENSIONS.contains(&ext_type),
            LacunaError::BadMint
        );
        offset = offset
            .checked_add(4)
            .and_then(|value| value.checked_add(ext_len))
            .ok_or(LacunaError::BadMint)?;
    }
    Ok(())
}
