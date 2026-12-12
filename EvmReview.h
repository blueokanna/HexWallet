#ifndef HEXWALLET_EVM_REVIEW_H
#define HEXWALLET_EVM_REVIEW_H

#include "EvmTransaction.h"
#include "WalletUi.h"
#include <stdio.h>
#include <string.h>

namespace hexwallet {

// Own the display strings until LVGL has copied them. Both transports present
// the same destination, operation, gas cap and transaction-wide details.
struct EvmReviewText {
  char network[48];
  char amount[256];
  char fee[112];
  char total[112];
  char details[kEvmReviewTextSize];
  const char *asset;

  bool prepare(const EvmSigningRequest &request, WalletUiTransactionReview &review) {
    if (!request.network || !request.network->symbol || !request.network->evm_chain_id)
      return false;
    const char *symbol = request.network->symbol;
    asset = request.has_call ? (request.token ? request.token->symbol
                                               : evm_token_standard_name(request.call.standard))
                             : symbol;
    if (!evm_review_amount(request, asset, amount, sizeof(amount)) ||
        !evm_review_details(request, details, sizeof(details)) ||
        !memchr(request.maximum_fee_text, '\0', sizeof(request.maximum_fee_text)) ||
        !request.maximum_fee_text[0])
      return false;
    // The formatter terminates each row with a newline. A final newline
    // would consume a full extra row in LVGL before the approval controls.
    const size_t length = strlen(details);
    if (length && details[length - 1] == '\n')
      details[length - 1] = '\0';
    const int title = snprintf(network, sizeof(network), "%s #%lu", symbol,
                               static_cast<unsigned long>(request.network->evm_chain_id));
    const int gas = snprintf(fee, sizeof(fee), "%s %s", request.maximum_fee_text, symbol);
    if (title <= 0 || static_cast<size_t>(title) >= sizeof(network) ||
        gas <= 0 || static_cast<size_t>(gas) >= sizeof(fee))
      return false;

    const bool remote = request.call.standard == EvmTokenStandard::LayerZeroOft ||
                        request.call.standard == EvmTokenStandard::LayerZeroOnft;
    static constexpr uint8_t zero[kEvmAddressSize] = {};
    const char *recipient = remote && !memcmp(request.call.recipient, zero, sizeof(zero))
                                ? request.remote_address_text : request.recipient_address;
    review = {};
    review.network = network;
    review.output_count = 1;
    review.outputs[0] = {0, amount, recipient, evm_operation_text(request), nullptr, true};
    review.fee = request.maximum_fee;
    review.fee_text = fee;
    review.fee_label = "MAX GAS FEE";
    review.details = details;
    if (!request.has_call && !request.opaque && request.protocol == EvmProtocolCall::None) {
      if (!evm_review_native_total(request, total, sizeof(total)))
        return false;
      review.total_label = "VALUE + MAX GAS";
      review.total_text = total;
    }
    if (request.opaque)
      review.note = "UNDECODED CODE. The amount is native call value only. Code may move other assets or grant permissions. Approve only after independently verifying the target and every data byte.";
    return true;
  }
};

} // namespace hexwallet
#endif
