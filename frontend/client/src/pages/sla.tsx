import { LegalPage } from "@/components/legal-page";
import { SLA_META, SLA_UPDATED, SlaContent, SlaIntro } from "@/components/sla-content";

export default function Sla() {
  return (
    <LegalPage title={SLA_META.title} description={SLA_META.description} intro={<SlaIntro />} updated={SLA_UPDATED}>
      <SlaContent />
    </LegalPage>
  );
}
