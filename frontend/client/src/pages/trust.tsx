import { LegalPage } from "@/components/legal-page";
import { TRUST_META, TRUST_UPDATED, TrustContent, TrustIntro } from "@/components/trust-content";

export default function Trust() {
  return (
    <LegalPage title={TRUST_META.title} description={TRUST_META.description} intro={<TrustIntro />} updated={TRUST_UPDATED}>
      <TrustContent />
    </LegalPage>
  );
}
