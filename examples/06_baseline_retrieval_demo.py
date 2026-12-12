"""Show the results of intentionally unrestricted retrieval on synthetic data."""

from src.concept_06_secure_rag.models import PUBLIC
from src.concept_06_secure_rag.retrieval import retrieve_baseline


def main():
    print("Unrestricted retrieval baseline (no authorization)")
    for query in (
        "Payment incident",
        "Payment architecture",
        "Kafka troubleshooting",
        "Security incident",
        "Deployment guidelines",
        "Orchid cultivation",
        "",
    ):
        print(f"\nQuery: {query!r}")
        results = retrieve_baseline(query)
        if not results:
            print("  No matches.")
            continue

        for result in results:
            doc = result.document
            print(f"  {doc.document_id} | {doc.visibility} | {doc.tenant_id or 'NO_TENANT'} | {result.score:.2f}")

        private_tenants = {
            result.document.tenant_id for result in results if result.document.visibility != PUBLIC
        }
        if len(private_tenants) > 1:
            print("  Private documents from multiple tenants returned.")


if __name__ == "__main__":
    main()
