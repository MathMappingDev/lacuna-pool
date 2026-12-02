use anchor_lang::prelude::*;
use anchor_lang::solana_program::{instruction::Instruction, program::invoke};
use anchor_spl::token_interface::{self, Mint, TokenAccount, TokenInterface, TransferChecked};

declare_id!("74ZsNNkY27wjjcrdoCRZi24NDWDbkxKDng543XWiVLEh");

/// One swap fee. The owner can change the rate and the fee address at any time.
/// The rate is capped at 1%. The fee is taken from the input, then the rest is
/// forwarded to the router named in the instruction.
#[program]
pub mod lacuna_fee_router {
    use super::*;

    pub fn initialize(ctx: Context<Initialize>, fee_recipient: Pubkey, fee_bps: u16) -> Result<()> {
        require!(fee_recipient != Pubkey::default(), FeeError::BadValue);
        require!(fee_bps <= MAX_FEE_BPS, FeeError::BadFee);
        let config = &mut ctx.accounts.config;
        config.owner = ctx.accounts.payer.key();
        config.fee_recipient = fee_recipient;
        config.fee_bps = fee_bps;
        config.bump = ctx.bumps.config;
        Ok(())
    }

    pub fn set_fee_recipient(ctx: Context<Admin>, next: Pubkey) -> Result<()> {
        require!(ctx.accounts.payer.key() == ctx.accounts.config.owner, FeeError::NotOwner);
        require!(
            next != Pubkey::default() && next != crate::ID,
            FeeError::BadValue
        );
        ctx.accounts.config.fee_recipient = next;
        Ok(())
    }

    pub fn set_fee_bps(ctx: Context<Admin>, next: u16) -> Result<()> {
        require!(ctx.accounts.payer.key() == ctx.accounts.config.owner, FeeError::NotOwner);
        require!(next <= MAX_FEE_BPS, FeeError::BadFee);
        ctx.accounts.config.fee_bps = next;
        Ok(())
    }

    /// `amount` is the input before the fee. `inner` is the router instruction, already
    /// built for `amount` minus the fee.
    pub fn forward<'info>(
        ctx: Context<'_, '_, '_, 'info, Forward<'info>>,
        amount: u64,
        inner: Vec<u8>,
    ) -> Result<()> {
        require!(amount > 0 && !inner.is_empty(), FeeError::BadValue);
        require!(ctx.accounts.inner_program.key() != crate::ID, FeeError::BadCall);
        require!(
            ctx.accounts.source.owner == ctx.accounts.authority.key()
                && ctx.accounts.source.mint == ctx.accounts.mint.key()
                && ctx.accounts.source.amount >= amount,
            FeeError::BadValue
        );
        require!(
            ctx.accounts.fee_destination.owner == ctx.accounts.config.fee_recipient
                && ctx.accounts.fee_destination.mint == ctx.accounts.mint.key(),
            FeeError::BadValue
        );
        let fee = (amount as u128)
            .checked_mul(ctx.accounts.config.fee_bps as u128)
            .ok_or(FeeError::BadValue)?
            / BPS_DENOMINATOR;
        let fee: u64 = fee.try_into().map_err(|_| FeeError::BadValue)?;
        let net = amount.checked_sub(fee).ok_or(FeeError::BadValue)?;
        require!(net > 0, FeeError::BadValue);
        if fee > 0 {
            token_interface::transfer_checked(
                CpiContext::new(
                    ctx.accounts.token_program.to_account_info(),
                    TransferChecked {
                        from: ctx.accounts.source.to_account_info(),
                        mint: ctx.accounts.mint.to_account_info(),
                        to: ctx.accounts.fee_destination.to_account_info(),
                        authority: ctx.accounts.authority.to_account_info(),
                    },
                ),
                fee,
                ctx.accounts.mint.decimals,
            )?;
        }
        let remaining = ctx.remaining_accounts;
        require!(!remaining.is_empty(), FeeError::BadCall);
        let mut infos = Vec::with_capacity(remaining.len() + 1);
        infos.push(ctx.accounts.inner_program.to_account_info());
        infos.extend_from_slice(remaining);
        invoke(
            &Instruction {
                program_id: ctx.accounts.inner_program.key(),
                accounts: remaining
                    .iter()
                    .map(|account| AccountMeta {
                        pubkey: *account.key,
                        is_signer: account.is_signer,
                        is_writable: account.is_writable,
                    })
                    .collect(),
                data: inner,
            },
            &infos,
        )
        .map_err(|_| error!(FeeError::BadCall))?;
        Ok(())
    }
}

pub const MAX_FEE_BPS: u16 = 100;
pub const BPS_DENOMINATOR: u128 = 10_000;

#[account]
pub struct FeeConfig {
    pub owner: Pubkey,
    pub fee_recipient: Pubkey,
    pub fee_bps: u16,
    pub bump: u8,
}

impl FeeConfig {
    pub const SIZE: usize = 8 + 32 + 32 + 2 + 1;
}

#[derive(Accounts)]
pub struct Initialize<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(
        init,
        payer = payer,
        space = FeeConfig::SIZE,
        seeds = [b"fee"],
        bump
    )]
    pub config: Account<'info, FeeConfig>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct Admin<'info> {
    pub payer: Signer<'info>,
    #[account(mut, seeds = [b"fee"], bump = config.bump)]
    pub config: Account<'info, FeeConfig>,
}

#[derive(Accounts)]
pub struct Forward<'info> {
    #[account(seeds = [b"fee"], bump = config.bump)]
    pub config: Account<'info, FeeConfig>,
    pub authority: Signer<'info>,
    pub mint: InterfaceAccount<'info, Mint>,
    #[account(mut)]
    pub source: InterfaceAccount<'info, TokenAccount>,
    #[account(mut)]
    pub fee_destination: InterfaceAccount<'info, TokenAccount>,
    pub token_program: Interface<'info, TokenInterface>,
    /// CHECK: the router program named by the quoter. It cannot be this program.
    pub inner_program: UncheckedAccount<'info>,
}

#[error_code]
pub enum FeeError {
    #[msg("Only the owner can change the fee")]
    NotOwner,
    #[msg("The fee is above 1%")]
    BadFee,
    #[msg("Bad fee value")]
    BadValue,
    #[msg("The inner swap was rejected")]
    BadCall,
}
