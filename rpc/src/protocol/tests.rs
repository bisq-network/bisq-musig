//! Tests of the trade state machine, as driven by [`TradeModel`].
//!
//! The DAG of legal moves itself is already checked in [`protocol::state`]. These tests cover what
//! `TradeModel` builds on it, in every state: the result of `update_state` (advance, no-op or
//! `IllegalStateTransition`), the state gates of the accessors, and full two-party trades through
//! every state that the `TradeModel` API can currently reach (the Warning, Redirect, Claim and
//! Penalty Tx closures are not implemented yet). The legal moves of each role are written out by
//! hand below, from the state docs and the transition graph in [`protocol::state`].

use bdk_wallet::bitcoin::address::NetworkUnchecked;
use bdk_wallet::bitcoin::{Address, Amount, FeeRate, Psbt};
use protocol::receiver::Receiver;
use protocol::state::ClosureType::{
    BuyersClaim, BuyersPenaltyTx, BuyersRedirect, Cooperative, Custom, Forced, SellersClaim,
    SellersPenaltyTx, SellersRedirect,
};
use protocol::state::TradeState::{
    BuyerReadyToRelease, BuyersWarning, CustomPayoutSigned, Deposit, Init, SellerReadyToRelease,
    SellersWarning, TradeClosed,
};

use super::*;

type Move = (TradeState, TradeState);

/// Moves that are legal for both the buyer and the seller.
const MOVES_FOR_EITHER: [Move; 15] = [
    (Init, Deposit),
    (Deposit, BuyerReadyToRelease),
    (Deposit, CustomPayoutSigned),
    (Deposit, BuyersWarning),
    (Deposit, SellersWarning),
    (BuyerReadyToRelease, CustomPayoutSigned),
    (BuyerReadyToRelease, BuyersWarning),
    (BuyerReadyToRelease, SellersWarning),
    (CustomPayoutSigned, BuyersWarning),
    (CustomPayoutSigned, SellersWarning),
    (CustomPayoutSigned, TradeClosed(Custom)),
    (BuyersWarning, TradeClosed(SellersRedirect)),
    (BuyersWarning, TradeClosed(BuyersClaim)),
    (SellersWarning, TradeClosed(BuyersRedirect)),
    (SellersWarning, TradeClosed(SellersClaim)),
];

/// Moves that are legal for the buyer only.
const MOVES_FOR_BUYER: [Move; 5] = [
    (BuyerReadyToRelease, TradeClosed(Cooperative)),
    (BuyerReadyToRelease, TradeClosed(Forced)),
    (CustomPayoutSigned, TradeClosed(Forced)),
    (TradeClosed(Cooperative), TradeClosed(SellersClaim)),
    (TradeClosed(Cooperative), TradeClosed(BuyersPenaltyTx)),
];

/// Moves that are legal for the seller only.
const MOVES_FOR_SELLER: [Move; 5] = [
    (BuyerReadyToRelease, SellerReadyToRelease),
    (SellerReadyToRelease, TradeClosed(Cooperative)),
    (SellerReadyToRelease, TradeClosed(Forced)),
    (TradeClosed(Cooperative), TradeClosed(BuyersClaim)),
    (TradeClosed(Cooperative), TradeClosed(SellersPenaltyTx)),
];

const ROLES: [Role; 4] = [
    Role::SellerAsMaker,
    Role::SellerAsTaker,
    Role::BuyerAsMaker,
    Role::BuyerAsTaker,
];

const fn is_buyer(role: Role) -> bool {
    matches!(role, Role::BuyerAsMaker | Role::BuyerAsTaker)
}

fn legal_moves(role: Role) -> impl Iterator<Item = Move> {
    let role_moves = if is_buyer(role) {
        MOVES_FOR_BUYER
    } else {
        MOVES_FOR_SELLER
    };
    MOVES_FOR_EITHER.into_iter().chain(role_moves)
}

/// Whether `to` can be reached from `from` in zero or more moves, each legal for either role. A
/// trader asked to move to a state that it has already reached (or passed) in this sense stays
/// put, without error, since the move could have been made already by the trader or its peer.
fn reached(from: TradeState, to: TradeState) -> bool {
    let all_moves = || {
        MOVES_FOR_EITHER
            .into_iter()
            .chain(MOVES_FOR_BUYER)
            .chain(MOVES_FOR_SELLER)
    };
    let mut seen = vec![from];
    let mut i = 0;
    while let Some(&state) = seen.get(i) {
        for (_, next) in all_moves().filter(|&(s, _)| s == state) {
            if !seen.contains(&next) {
                seen.push(next);
            }
        }
        i += 1;
    }
    seen.contains(&to)
}

fn trade_model(role: Role, state: TradeState) -> TradeModel {
    let mut trade_model = TradeModel::new(format!("{role:?}-trade"), role);
    trade_model.state = state;
    trade_model
}

#[test]
fn update_state_follows_transition_table_from_every_state() {
    for role in ROLES {
        let mut legal_move_count = 0;
        for from in TradeState::VALUES {
            for to in TradeState::VALUES {
                let mut trade_model = trade_model(role, from);
                let result = trade_model.update_state(to);
                let ctx = format!("{role:?}: {from} -> {to}: {result:?}");

                if reached(to, from) {
                    assert!(matches!(result, Ok(false)), "{ctx}");
                    assert_eq!(trade_model.state, from, "{ctx}");
                } else if legal_moves(role).any(|m| m == (from, to)) {
                    assert!(matches!(result, Ok(true)), "{ctx}");
                    assert_eq!(trade_model.state, to, "{ctx}");
                    legal_move_count += 1;
                } else {
                    let Err(ProtocolErrorKind::IllegalStateTransition {
                        role: r,
                        old_state,
                        new_state,
                    }) = result
                    else {
                        panic!("{ctx}");
                    };
                    assert_eq!((r, old_state, new_state), (role, from, to), "{ctx}");
                    assert_eq!(trade_model.state, from, "{ctx}");
                }
            }
        }
        assert_eq!(legal_move_count, legal_moves(role).count(), "{role:?}");
    }
}

#[test]
fn state_gated_accessors_deny_access_outside_their_states() {
    fn denied<T>(result: &Result<T>) -> bool {
        matches!(result, Err(ProtocolErrorKind::AccessDenied))
    }

    for role in ROLES {
        for state in TradeState::VALUES {
            let m = trade_model(role, state);
            let ctx = format!("{role:?} in {state}");

            assert_eq!(denied(&m.deposit_psbt()), state == Init, "{ctx}");
            assert_eq!(denied(&m.signed_deposit_tx()), state == Init, "{ctx}");
            assert_eq!(
                denied(&m.my_private_key_share_for_peer_output()),
                !matches!(state, SellerReadyToRelease | TradeClosed(Cooperative)),
                "{ctx}"
            );
            assert_eq!(
                denied(&m.signed_swap_tx()),
                state != TradeClosed(Forced),
                "{ctx}"
            );
            let custom = matches!(state, CustomPayoutSigned | TradeClosed(Custom));
            assert_eq!(denied(&m.custom_payout_psbt()), !custom, "{ctx}");
            assert_eq!(denied(&m.signed_custom_payout_tx()), !custom, "{ctx}");
        }
    }
}

// The rest of this module plays out full trades between two in-process trade models with mock
// wallets, using the same calls and mock trade parameters as the musigd gRPC server and its Java
// test client, `TradeProtocolClient`.

struct Trade {
    buyer: TradeModel,
    seller: TradeModel,
}

fn mock_trade_fee_receiver() -> Result<Receiver<NetworkUnchecked>> {
    Ok(Receiver {
        address: "bcrt1qwk6p86mzqmstcsg99qlu2mhsp3766u68jktv6k".parse()?,
        amount: Amount::from_sat(5_000),
    })
}

fn mock_redirection_receivers() -> Result<Vec<Receiver<NetworkUnchecked>>> {
    [
        (
            "bcrt1phc8m8vansnl4utths947mjquprw20puwrrdfrwx8akeeu2tqwklsnxsvf0",
            160_000,
        ),
        ("bcrt1qwk6p86mzqmstcsg99qlu2mhsp3766u68jktv6k", 80_000),
        ("2N2x2bA28AsLZZEHss4SjFoyToQV5YYZsJM", 15_055),
    ]
    .into_iter()
    .map(|(address, amount)| {
        Ok(Receiver {
            address: address.parse()?,
            amount: Amount::from_sat(amount),
        })
    })
    .collect()
}

fn exchanged_keys(m: &TradeModel) -> Result<ExchangedKeys<'static, ByVal>> {
    let keys = m.my_key_shares()?;
    Ok(ExchangedKeys {
        buyer_payout: *keys.buyer_payout,
        seller_payout: *keys.seller_payout,
        multisig_script: *keys.multisig_script,
    })
}

type NonceSharesMessage = (
    Psbt,
    ExchangedAddresses<'static, ByVal, NetworkUnchecked>,
    ExchangedNonces<'static, ByVal>,
);

fn nonce_shares_message(m: &TradeModel) -> Result<NonceSharesMessage> {
    let unchecked = |a: &Address| a.as_unchecked().clone();
    let addresses = m.my_addresses()?;
    let n = m.my_nonce_shares()?;
    Ok((
        m.my_half_deposit_psbt()?.clone(),
        ExchangedAddresses {
            warning_tx_fee_bump: unchecked(addresses.warning_tx_fee_bump),
            redirect_tx_fee_bump: unchecked(addresses.redirect_tx_fee_bump),
            claim_tx_payout: unchecked(addresses.claim_tx_payout),
        },
        ExchangedNonces {
            swap_tx_input: n.swap_tx_input.clone(),
            buyers_warning_tx_buyer_input: n.buyers_warning_tx_buyer_input.clone(),
            buyers_warning_tx_seller_input: n.buyers_warning_tx_seller_input.clone(),
            sellers_warning_tx_buyer_input: n.sellers_warning_tx_buyer_input.clone(),
            sellers_warning_tx_seller_input: n.sellers_warning_tx_seller_input.clone(),
            buyers_redirect_tx_input: n.buyers_redirect_tx_input.clone(),
            sellers_redirect_tx_input: n.sellers_redirect_tx_input.clone(),
            buyers_claim_tx_input: n.buyers_claim_tx_input.clone(),
            sellers_claim_tx_input: n.sellers_claim_tx_input.clone(),
        },
    ))
}

fn exchanged_sigs(m: &TradeModel) -> Result<ExchangedSigs<'static, ByVal>> {
    let s = m.my_partial_signatures_on_peer_txs()?;
    Ok(ExchangedSigs {
        peers_warning_tx_buyer_input_partial_signature: *s
            .peers_warning_tx_buyer_input_partial_signature,
        peers_warning_tx_seller_input_partial_signature: *s
            .peers_warning_tx_seller_input_partial_signature,
        peers_redirect_tx_input_partial_signature: *s.peers_redirect_tx_input_partial_signature,
        peers_claim_tx_input_partial_signature: *s.peers_claim_tx_input_partial_signature,
        swap_tx_input_partial_signature: s.swap_tx_input_partial_signature.copied(),
        swap_tx_input_sighash: s.swap_tx_input_sighash.copied(),
        contractual_txids: s.contractual_txids,
    })
}

/// Exchange keys, addresses and nonces (Messages A & B), as in the `InitTrade` and
/// `GetNonceShares` RPCs.
fn exchange_nonce_shares(m: &mut TradeModel, peer_keys: &ExchangedKeys<ByVal>) -> Result<()> {
    m.set_peer_key_shares(peer_keys);
    m.aggregate_key_shares()?;
    m.set_trade_amount(Amount::from_sat(200_000));
    m.set_buyers_security_deposit(Amount::from_sat(30_000));
    m.set_sellers_security_deposit(Amount::from_sat(30_000));
    m.set_deposit_tx_fee_rate(FeeRate::from_sat_per_kwu(3_125));
    m.set_prepared_tx_fee_rate(FeeRate::from_sat_per_kwu(2_500));
    m.set_trade_fee_receiver(Some(mock_trade_fee_receiver()?))?;
    m.init_my_addresses()?;
    m.init_my_half_deposit_psbt()?;
    m.init_my_nonce_shares()?;
    assert_eq!(m.redirection_amount_msat()?, 256_115_000);
    Ok(())
}

/// Sign the prepared txs, as in the first `GetPartialSignatures` RPC call.
fn sign_partial(m: &mut TradeModel, (psbt, addresses, nonces): NonceSharesMessage) -> Result<()> {
    m.set_peer_half_deposit_psbt(psbt);
    m.compute_unsigned_deposit_tx()?;
    m.set_redirection_receivers(
        mock_redirection_receivers()?
            .into_iter()
            .map(Ok::<_, ProtocolErrorKind>),
    )?;
    m.check_redirect_tx_params()?;
    m.set_peer_addresses(addresses)?;
    m.compute_unsigned_prepared_txs()?;
    m.set_peer_nonce_shares(nonces);
    m.aggregate_nonce_shares()?;
    m.sign_partial()
}

/// Sign the Deposit Tx (Messages C & D), as in the `SignDepositTx` RPC.
fn sign_deposit_tx(m: &mut TradeModel, peer_sigs: &ExchangedSigs<ByVal>) -> Result<()> {
    if m.am_buyer() {
        m.sign_swap_tx_input_partial(
            peer_sigs
                .swap_tx_input_sighash
                .expect("seller sends sighash"),
        )?;
    }
    m.set_peer_partial_signatures_on_my_txs(peer_sigs);
    m.aggregate_partial_signatures()?;
    m.compute_my_signed_prepared_txs()?;
    assert!(matches!(
        m.deposit_psbt(),
        Err(ProtocolErrorKind::AccessDenied)
    ));
    assert!(m.sign_deposit_psbt()?);
    assert_eq!(m.state, Deposit);
    Ok(())
}

/// Play out the trade up to the `Deposit` state for both traders, checking the results on the way.
fn trade_in_deposit_state(taker_is_buyer: bool) -> Result<Trade> {
    let (buyer_role, seller_role) = if taker_is_buyer {
        (Role::BuyerAsTaker, Role::SellerAsMaker)
    } else {
        (Role::BuyerAsMaker, Role::SellerAsTaker)
    };
    let (mut buyer, mut seller) = (
        trade_model(buyer_role, Init),
        trade_model(seller_role, Init),
    );
    buyer.init_my_key_shares()?;
    seller.init_my_key_shares()?;
    let (buyer_keys, seller_keys) = (exchanged_keys(&buyer)?, exchanged_keys(&seller)?);
    exchange_nonce_shares(&mut buyer, &seller_keys)?;
    exchange_nonce_shares(&mut seller, &buyer_keys)?;

    let (buyer_nonces, seller_nonces) = (
        nonce_shares_message(&buyer)?,
        nonce_shares_message(&seller)?,
    );
    sign_partial(&mut buyer, seller_nonces)?;
    sign_partial(&mut seller, buyer_nonces)?;

    let (buyer_sigs, seller_sigs) = (exchanged_sigs(&buyer)?, exchanged_sigs(&seller)?);
    // In the `Init` state, the buyer withholds his Swap Tx partial signature, but the seller doesn't,
    // and both traders send the contractual txids, which must agree:
    assert!(buyer_sigs.swap_tx_input_partial_signature.is_none());
    assert!(seller_sigs.swap_tx_input_partial_signature.is_some());
    let buyer_txids = buyer_sigs
        .contractual_txids
        .as_ref()
        .expect("sent in Init state");
    let seller_txids = seller_sigs
        .contractual_txids
        .as_ref()
        .expect("sent in Init state");
    assert_eq!(buyer_txids.deposit, seller_txids.deposit);
    assert_eq!(buyer_txids.buyers_warning, seller_txids.buyers_warning);
    assert_eq!(buyer_txids.sellers_warning, seller_txids.sellers_warning);
    assert_eq!(buyer_txids.buyers_redirect, seller_txids.buyers_redirect);
    assert_eq!(buyer_txids.sellers_redirect, seller_txids.sellers_redirect);
    let deposit_txid = buyer_txids.deposit;

    sign_deposit_tx(&mut seller, &buyer_sigs)?;
    sign_deposit_tx(&mut buyer, &seller_sigs)?;
    // Past `Init`, the contractual txids are no longer sent, and the buyer still withholds his Swap
    // Tx partial signature:
    assert!(exchanged_sigs(&buyer)?.contractual_txids.is_none());
    assert!(exchanged_sigs(&seller)?.contractual_txids.is_none());
    assert!(
        exchanged_sigs(&buyer)?
            .swap_tx_input_partial_signature
            .is_none()
    );

    buyer.combine_deposit_psbts(seller.deposit_psbt()?.clone())?;
    seller.combine_deposit_psbts(buyer.deposit_psbt()?.clone())?;
    assert_eq!(buyer.signed_deposit_tx()?.compute_txid(), deposit_txid);
    assert_eq!(seller.signed_deposit_tx()?.compute_txid(), deposit_txid);

    Ok(Trade { buyer, seller })
}

impl Trade {
    /// The buyer confirms payment and reveals his Swap Tx partial signature (Message E), as in the
    /// second `GetPartialSignatures` and first `SignSwapTx` RPC calls.
    fn buyer_ready_to_release(&mut self) -> Result<()> {
        assert!(self.buyer.set_buyer_ready_to_release()?);
        assert!(
            !self.buyer.set_buyer_ready_to_release()?,
            "repeated move is a no-op"
        );
        assert_eq!(self.buyer.state, BuyerReadyToRelease);
        let sig = exchanged_sigs(&self.buyer)?.swap_tx_input_partial_signature;

        self.seller
            .set_swap_tx_input_peers_partial_signature(sig.expect("revealed when ready"));
        self.seller.aggregate_swap_tx_partial_signatures()?;
        assert!(self.seller.set_buyer_ready_to_release()?);
        assert_eq!(self.seller.state, BuyerReadyToRelease);
        Ok(())
    }

    /// The seller confirms receipt of payment, as in the second `SignSwapTx` RPC call, returning
    /// her private key share for the buyer's payout (Message F).
    fn seller_ready_to_release(&mut self) -> Result<Scalar> {
        self.seller.compute_signed_swap_tx()?;
        assert!(matches!(
            self.seller.my_private_key_share_for_peer_output(),
            Err(ProtocolErrorKind::AccessDenied)
        ));
        assert!(self.seller.set_seller_ready_to_release()?);
        assert_eq!(self.seller.state, SellerReadyToRelease);
        Ok(*self.seller.my_private_key_share_for_peer_output()?)
    }

    fn sign_custom_payout_psbt(m: &mut TradeModel) -> Result<bool> {
        m.set_sellers_custom_payout_amount_excluding_fee(Amount::from_sat(245_000));
        m.set_custom_payout_tx_fee_rate(FeeRate::from_sat_per_kwu(3_750));
        m.compute_custom_payout_tx()?;
        m.sign_custom_payout_psbt()
    }
}

/// Close the trade as in the `CloseTrade` RPC, given the peer's private key share for our payout.
fn close_cooperatively(m: &mut TradeModel, peers_prv_key_share: Scalar) -> Result<()> {
    m.set_penalty_tx_fee_rate(Some(FeeRate::from_sat_per_kwu(3_750)))?;
    m.compute_unsigned_penalty_tx()?;
    m.set_peer_private_key_share_for_my_output(peers_prv_key_share)?;
    let prv_key = *m.aggregate_private_keys_for_my_output()?;
    assert_eq!(
        prv_key.base_point_mul(),
        *m.keys.my_payout_ctx_mut().aggregated_key()?.pub_key()
    );
    m.compute_signed_penalty_tx()?;
    assert!(m.close_trade(Cooperative)?);
    assert!(!m.close_trade(Cooperative)?, "repeated move is a no-op");
    assert_eq!(m.state, TradeClosed(Cooperative));
    m.signed_penalty_tx()?;
    assert!(matches!(
        m.signed_swap_tx(),
        Err(ProtocolErrorKind::AccessDenied)
    ));
    Ok(())
}

/// The seller gives up waiting for the buyer and force-closes by publishing the Swap Tx, which the
/// buyer then picks up from the network to recover the seller's key share for his payout.
fn force_close(trade: &mut Trade, sellers_prv_key_share: Scalar) -> Result<()> {
    let Trade { buyer, seller } = trade;
    seller.set_penalty_tx_fee_rate(None)?;
    seller.compute_unsigned_penalty_tx()?;
    assert!(seller.close_trade(Forced)?);
    assert_eq!(seller.state, TradeClosed(Forced));
    let swap_tx = seller.signed_swap_tx()?.clone();
    assert!(matches!(
        seller.my_private_key_share_for_peer_output(),
        Err(ProtocolErrorKind::AccessDenied)
    ));

    buyer.set_penalty_tx_fee_rate(Some(FeeRate::from_sat_per_kwu(3_750)))?;
    buyer.compute_unsigned_penalty_tx()?;
    buyer.recover_seller_private_key_share_for_buyer_output(&swap_tx)?;
    assert_eq!(
        *buyer.keys.buyer_payout_ctx.peers_key_share()?.prv_key()?,
        sellers_prv_key_share
    );
    buyer.aggregate_private_keys_for_my_output()?;
    buyer.compute_signed_penalty_tx()?;
    assert!(buyer.close_trade(Forced)?);
    assert_eq!(buyer.state, TradeClosed(Forced));
    Ok(())
}

#[test]
fn cooperative_trade_passes_through_expected_states() -> Result<()> {
    for taker_is_buyer in [true, false] {
        let mut trade = trade_in_deposit_state(taker_is_buyer)?;
        trade.buyer_ready_to_release()?;
        let sellers_prv_key_share = trade.seller_ready_to_release()?;

        close_cooperatively(&mut trade.buyer, sellers_prv_key_share)?;
        // Still accessible in the closed state, to send to the seller (Message G):
        let buyers_prv_key_share = *trade.buyer.my_private_key_share_for_peer_output()?;
        close_cooperatively(&mut trade.seller, buyers_prv_key_share)?;

        // A trade closed cooperatively cannot subsequently be force-closed:
        let result = trade.buyer.close_trade(Forced);
        assert!(
            matches!(
                result,
                Err(ProtocolErrorKind::IllegalStateTransition {
                    old_state: TradeClosed(Cooperative),
                    new_state: TradeClosed(Forced),
                    ..
                })
            ),
            "{result:?}"
        );
        assert_eq!(trade.buyer.state, TradeClosed(Cooperative));
    }
    Ok(())
}

#[test]
fn forced_trade_passes_through_expected_states() -> Result<()> {
    for taker_is_buyer in [true, false] {
        let mut trade = trade_in_deposit_state(taker_is_buyer)?;
        trade.buyer_ready_to_release()?;
        let sellers_prv_key_share = trade.seller_ready_to_release()?;
        force_close(&mut trade, sellers_prv_key_share)?;
    }
    Ok(())
}

#[test]
fn mediated_trade_passes_through_expected_states() -> Result<()> {
    for taker_is_buyer in [true, false] {
        let Trade {
            mut buyer,
            mut seller,
        } = trade_in_deposit_state(taker_is_buyer)?;
        for m in [&mut buyer, &mut seller] {
            assert!(matches!(
                m.custom_payout_psbt(),
                Err(ProtocolErrorKind::AccessDenied)
            ));
            assert!(Trade::sign_custom_payout_psbt(m)?);
            assert_eq!(m.state, CustomPayoutSigned);
        }
        // Having signed a Custom Payout Tx, the buyer may not then become ready to release, so he
        // keeps on withholding his Swap Tx partial signature:
        assert!(!buyer.set_buyer_ready_to_release()?);
        assert_eq!(buyer.state, CustomPayoutSigned);
        assert!(
            exchanged_sigs(&buyer)?
                .swap_tx_input_partial_signature
                .is_none()
        );

        seller.combine_custom_payout_psbts(buyer.custom_payout_psbt()?.clone())?;
        assert!(
            !seller.sign_custom_payout_psbt()?,
            "repeated move is a no-op"
        );
        assert!(seller.close_trade(Custom)?);
        assert_eq!(seller.state, TradeClosed(Custom));
        let custom_payout_txid = seller.signed_custom_payout_tx()?.compute_txid();
        assert_eq!(
            buyer.custom_payout_psbt()?.unsigned_tx.compute_txid(),
            custom_payout_txid
        );
    }
    Ok(())
}

#[test]
fn forced_trade_after_buyer_accepts_mediation_passes_through_expected_states() -> Result<()> {
    for taker_is_buyer in [true, false] {
        let mut trade = trade_in_deposit_state(taker_is_buyer)?;
        trade.buyer_ready_to_release()?;
        let sellers_prv_key_share = trade.seller_ready_to_release()?;

        // The buyer accepts the mediator's proposal, but the seller can no longer do so, as she has
        // already released her key share for the buyer's payout:
        assert!(Trade::sign_custom_payout_psbt(&mut trade.buyer)?);
        assert_eq!(trade.buyer.state, CustomPayoutSigned);
        let result = Trade::sign_custom_payout_psbt(&mut trade.seller);
        assert!(
            matches!(
                result,
                Err(ProtocolErrorKind::IllegalStateTransition {
                    old_state: SellerReadyToRelease,
                    new_state: CustomPayoutSigned,
                    ..
                })
            ),
            "{result:?}"
        );
        assert_eq!(trade.seller.state, SellerReadyToRelease);

        force_close(&mut trade, sellers_prv_key_share)?;
    }
    Ok(())
}
