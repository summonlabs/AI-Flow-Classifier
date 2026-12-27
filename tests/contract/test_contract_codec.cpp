// AI Flow Classifier 1.0.0
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0
//
// What the record and message codecs promise: what was accepted can be read back, a reason cannot
// carry a line break, and a count is checked against the bytes before memory is reserved for it.

#include <cstdint>
#include <string>

#include "ai_flow_classifier/ai_flow_classifier.hpp"
#include "test_framework.hpp"

namespace {

[[nodiscard]] aifc::CodecLimits default_limits() {
  return aifc::CodecLimits::from(aifc::ResourceLimits{});
}

[[nodiscard]] aifc::EvidenceRecord withdrawn_record(const std::string& reason) {
  aifc::EvidenceRecord record;
  record.id = aifc::make_evidence_id("ev-1");
  record.publisher = aifc::make_publisher_id("publisher-1");
  record.generation = aifc::EvidenceGeneration{1};
  record.state = aifc::EvidenceState::EVIDENCE_SUPERSEDED;
  record.state_reason = reason;
  record.content_digest = aifc::compute_evidence_digest(record);
  return record;
}

AIFC_TEST("contract_codec/a_long_reason_that_was_stored_can_be_read_back") {
  const std::string reason(2000, 'r');

  aifc::BufferWriter evidence(aifc::kMaxFramePayload);
  AIFC_CHECK_OK(aifc::encode_evidence_record(evidence, withdrawn_record(reason)));
  aifc::BufferReader evidence_reader(evidence.bytes(), aifc::kMaxStringBytes);
  const auto record = aifc::decode_evidence_record(evidence_reader, default_limits());
  AIFC_CHECK_OK(record);
  AIFC_CHECK_EQ(record.value().state_reason, reason);

  aifc::RevocationRecord revocation;
  revocation.revoked_by_publisher = aifc::make_publisher_id("publisher-1");
  revocation.reason = reason;
  aifc::BufferWriter revoked(aifc::kMaxFramePayload);
  AIFC_CHECK_OK(aifc::encode_revocation(revoked, revocation));
  aifc::BufferReader revoked_reader(revoked.bytes(), aifc::kMaxStringBytes);
  const auto read_revocation = aifc::decode_revocation(revoked_reader, default_limits());
  AIFC_CHECK_OK(read_revocation);
  AIFC_CHECK_EQ(read_revocation.value().reason, reason);

  // A decision repeats the reason of every record it cites.
  aifc::Classification classification;
  aifc::EvidenceCitation citation;
  citation.id = aifc::make_evidence_id("ev-1");
  citation.publisher = aifc::make_publisher_id("publisher-1");
  citation.detail = reason;
  classification.citations.push_back(citation);
  aifc::BufferWriter decided(aifc::kMaxFramePayload);
  AIFC_CHECK_OK(aifc::encode_classification(decided, classification));
  aifc::BufferReader decided_reader(decided.bytes(), aifc::kMaxStringBytes);
  const auto read_classification = aifc::decode_classification(decided_reader, default_limits());
  AIFC_CHECK_OK(read_classification);
  AIFC_CHECK_EQ(read_classification.value().citations.size(), std::size_t{1});
}

AIFC_TEST("contract_codec/a_reason_with_a_line_break_is_refused") {
  aifc::WithdrawEvidenceRequest withdrawal;
  withdrawal.evidence = aifc::make_evidence_id("ev-1");
  withdrawal.reason = "done\n    - ev-9 [SELECTED] source=DECLARED_AUTHENTICATED";
  aifc::ByteBuffer withdrawal_bytes;
  AIFC_CHECK_OK(aifc::encode_withdraw_evidence(withdrawal, withdrawal_bytes));
  AIFC_CHECK_ERR(aifc::decode_withdraw_evidence(withdrawal_bytes, default_limits()),
                 aifc::ErrorCode::MALFORMED_RECORD);

  aifc::RevokeGenerationRequest revocation;
  revocation.generation = aifc::FlowGeneration{1};
  revocation.reason = "done\r\nstate CURRENT";
  aifc::ByteBuffer revocation_bytes;
  AIFC_CHECK_OK(aifc::encode_revoke_generation(revocation, revocation_bytes));
  AIFC_CHECK_ERR(aifc::decode_revoke_generation(revocation_bytes, default_limits()),
                 aifc::ErrorCode::MALFORMED_RECORD);
}

AIFC_TEST("contract_codec/a_withdrawal_reason_has_the_bound_of_every_other_reason") {
  aifc::WithdrawEvidenceRequest request;
  request.evidence = aifc::make_evidence_id("ev-1");
  request.reason = std::string(aifc::kMaxStringBytes, 'r');
  aifc::ByteBuffer bytes;
  AIFC_CHECK_OK(aifc::encode_withdraw_evidence(request, bytes));
  AIFC_CHECK_OK(aifc::decode_withdraw_evidence(bytes, default_limits()));

  request.reason += 'r';
  AIFC_CHECK_OK(aifc::encode_withdraw_evidence(request, bytes));
  AIFC_CHECK_ERR(aifc::decode_withdraw_evidence(bytes, default_limits()),
                 aifc::ErrorCode::CAPACITY_EXCEEDED);
}

AIFC_TEST("contract_codec/a_count_the_bytes_cannot_hold_is_refused_before_memory_is_reserved") {
  aifc::CodecLimits limits = default_limits();
  limits.max_collection_count = UINT32_MAX;

  aifc::BufferWriter forged(256);
  AIFC_CHECK_OK(forged.put_u32(UINT32_MAX));
  AIFC_CHECK_OK(forged.put_u64(0));
  AIFC_CHECK_ERR(aifc::decode_classify_response(forged.bytes(), limits),
                 aifc::ErrorCode::MALFORMED_RECORD);

  // The last eight bytes of a decision without citations are its two counts.
  aifc::BufferWriter decided(1024);
  AIFC_CHECK_OK(aifc::encode_classification(decided, aifc::Classification{}));
  aifc::ByteBuffer bytes = decided.take();
  AIFC_CHECK(bytes.size() > 8U);
  aifc::store_u32_le(bytes.data() + (bytes.size() - 8U), UINT32_MAX);
  aifc::BufferReader reader(bytes, aifc::kMaxStringBytes);
  AIFC_CHECK_ERR(aifc::decode_classification(reader, limits), aifc::ErrorCode::MALFORMED_RECORD);
}

AIFC_TEST("contract_codec/the_json_rendering_has_no_raw_control_character") {
  aifc::Classification classification;
  aifc::EvidenceCitation citation;
  citation.id = aifc::make_evidence_id("ev-1");
  citation.detail = std::string("bell\x07 and escape\x1B[2J");
  classification.citations.push_back(citation);
  const std::string json = aifc::render_classification_json(classification);
  bool clean = true;
  for (char ch : json) clean = clean && static_cast<unsigned char>(ch) >= 0x20U;
  AIFC_CHECK_MSG(clean, "the rendering is not valid JSON: " << json);
}

}  // namespace
