export const SOCIAL_NAMESPACE = "https://w3id.org/people/gonzalob/social#";

export const SOCIAL_CONTEXT_V1 = {
  "@context": {
    "@version": 1.1,
    "@protected": true,
    foaf: "http://xmlns.com/foaf/0.1/",
    schema: "https://schema.org/",
    social: SOCIAL_NAMESPACE,

    SocialProfileCredential: "social:SocialProfileCredential",
    SocialProfileVerification: "social:SocialProfileVerification",

    sameAs: { "@id": "schema:sameAs", "@type": "@id" },

    account: {
      "@id": "foaf:account",
      "@context": {
        "@protected": true,
        OnlineAccount: "foaf:OnlineAccount",
        network: "social:network",
        service: { "@id": "foaf:accountServiceHomepage", "@type": "@id" },
        username: "foaf:accountName",
        url: { "@id": "foaf:homepage", "@type": "@id" },
      },
    },
  },
} as const;
