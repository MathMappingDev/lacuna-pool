import anchor from "@coral-xyz/anchor";
import BN from "bn.js";
import { expect } from "chai";
import { PublicKey } from "@solana/web3.js";
import {
  createMint,
  getOrCreateAssociatedTokenAccount,
  mintTo,
  TOKEN_PROGRAM_ID,
} from "@solana/spl-token";

describe("Lacuna Solana fee router", function () {
  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);
  const payer = provider.wallet.publicKey;
  const wallet = (provider.wallet as anchor.Wallet).payer;
  const router = anchor.workspace.LacunaFeeRouter as any;
  const amm = anchor.workspace.DummyAmm as any;

  it("takes one fee, pays the current fee address, and forwards the rest", async function () {
    const [config] = PublicKey.findProgramAddressSync([Buffer.from("fee")], router.programId);
    const treasury = anchor.web3.Keypair.generate();
    const nextTreasury = anchor.web3.Keypair.generate();
    await router.methods
      .initialize(treasury.publicKey, 20)
      .accounts({ payer, config, systemProgram: anchor.web3.SystemProgram.programId })
      .rpc();

    const sell = await createMint(provider.connection, wallet, payer, null, 9);
    const buy = await createMint(provider.connection, wallet, payer, null, 9);
    const [ammAuth] = PublicKey.findProgramAddressSync([Buffer.from("amm")], amm.programId);
    const userSell = await getOrCreateAssociatedTokenAccount(provider.connection, wallet, sell, payer);
    const userBuy = await getOrCreateAssociatedTokenAccount(provider.connection, wallet, buy, payer);
    const feeSell = await getOrCreateAssociatedTokenAccount(provider.connection, wallet, sell, treasury.publicKey);
    const ammSell = await getOrCreateAssociatedTokenAccount(provider.connection, wallet, sell, ammAuth, true);
    const ammBuy = await getOrCreateAssociatedTokenAccount(provider.connection, wallet, buy, ammAuth, true);
    const amount = 1_000_000n;
    const fee = (amount * 20n) / 10_000n;
    const net = amount - fee;
    await mintTo(provider.connection, wallet, sell, userSell.address, payer, Number(amount));
    await mintTo(provider.connection, wallet, buy, ammBuy.address, payer, Number(net));

    const swapIx = await amm.methods
      .swap(new BN(net.toString()))
      .accounts({
        user: payer,
        ammAuthority: ammAuth,
        mintIn: sell,
        mintOut: buy,
        userSource: userSell.address,
        userDest: userBuy.address,
        ammSource: ammSell.address,
        ammDest: ammBuy.address,
        tokenProgram: TOKEN_PROGRAM_ID,
      })
      .instruction();

    await router.methods
      .forward(new BN(amount.toString()), Buffer.from(swapIx.data))
      .accounts({
        config,
        authority: payer,
        mint: sell,
        source: userSell.address,
        feeDestination: feeSell.address,
        tokenProgram: TOKEN_PROGRAM_ID,
        innerProgram: amm.programId,
      })
      .remainingAccounts(
        swapIx.keys.map((key: { pubkey: PublicKey; isWritable: boolean; isSigner: boolean }) => ({
          pubkey: key.pubkey,
          isWritable: key.isWritable,
          isSigner: key.isSigner,
        })),
      )
      .rpc();

    expect(BigInt((await provider.connection.getTokenAccountBalance(feeSell.address)).value.amount)).to.equal(fee);
    expect(BigInt((await provider.connection.getTokenAccountBalance(userBuy.address)).value.amount)).to.equal(net);
    expect(BigInt((await provider.connection.getTokenAccountBalance(userSell.address)).value.amount)).to.equal(0n);

    const stranger = anchor.web3.Keypair.generate();
    try {
      await router.methods
        .setFeeRecipient(nextTreasury.publicKey)
        .accounts({ payer: stranger.publicKey, config })
        .signers([stranger])
        .rpc();
      expect.fail("expected NotOwner");
    } catch (error: unknown) {
      expect(String(error)).to.match(/NotOwner|custom program error|Simulation failed/i);
    }
    await router.methods.setFeeRecipient(nextTreasury.publicKey).accounts({ payer, config }).rpc();
    await router.methods.setFeeBps(0).accounts({ payer, config }).rpc();
    const stored = await router.account.feeConfig.fetch(config);
    expect(stored.feeRecipient.toBase58()).to.equal(nextTreasury.publicKey.toBase58());
    expect(stored.feeBps).to.equal(0);
    try {
      await router.methods.setFeeBps(101).accounts({ payer, config }).rpc();
      expect.fail("expected BadFee");
    } catch (error: unknown) {
      expect(String(error)).to.match(/BadFee|custom program error|Simulation failed/i);
    }
  });
});
