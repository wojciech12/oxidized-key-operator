package org.keycloak.operator.controllers;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.keycloak.operator.Config;
import org.keycloak.operator.ContextUtils;
import org.keycloak.operator.crds.v2beta1.deployment.Keycloak;
import org.keycloak.operator.crds.v2beta1.deployment.spec.NetworkPolicySpec;
import org.keycloak.operator.crds.v2beta1.realmimport.KeycloakRealmImport;

import io.fabric8.kubernetes.api.model.ConfigMap;
import io.fabric8.kubernetes.api.model.ConfigMapBuilder;
import io.fabric8.kubernetes.api.model.HasMetadata;
import io.fabric8.kubernetes.api.model.KubernetesResourceList;
import io.fabric8.kubernetes.api.model.Quantity;
import io.fabric8.kubernetes.api.model.Secret;
import io.fabric8.kubernetes.api.model.SecretBuilder;
import io.fabric8.kubernetes.api.model.apps.StatefulSet;
import io.fabric8.kubernetes.client.KubernetesClient;
import io.fabric8.kubernetes.client.dsl.MixedOperation;
import io.fabric8.kubernetes.client.dsl.NonNamespaceOperation;
import io.fabric8.kubernetes.client.dsl.Resource;
import io.fabric8.kubernetes.client.utils.Serialization;
import io.javaoperatorsdk.operator.api.reconciler.Context;
import io.javaoperatorsdk.operator.api.reconciler.dependent.managed.ManagedWorkflowAndDependentResourceContext;
import org.mockito.Mockito;

/**
 * Writes what the official operator would create for each input. It calls the
 * operator's own builders; only the cluster around them is a mock. It lives in
 * their package because some of them are not public.
 *
 * An input holds one Keycloak and then any KeycloakRealmImports of it.
 *
 * Arguments: the release, the inputs directory, the outputs directory.
 */
public class Record {

    public static void main(String[] args) throws Exception {
        String release = args[0];
        List<Path> inputs;
        try (var files = Files.list(Path.of(args[1]))) {
            inputs = files.sorted().toList();
        }
        for (Path input : inputs) {
            // A document may start with comments, which the split leaves as a document of their own.
            List<String> documents = new ArrayList<>(List.of(Files.readString(input).split("(?m)^---$")));
            Keycloak kc = Serialization.unmarshal(documents.remove(0), Keycloak.class);
            // KeycloakController.reconcile writes this default to the object before it builds anything.
            if (kc.getSpec().getInstances() == null) {
                kc.getSpec().setInstances(1);
            }

            Context<Keycloak> context = context(release);
            List<HasMetadata> objects = new ArrayList<>();
            objects.add(new KeycloakAdminSecretDependentResource().desired(kc, context));
            StatefulSet server = new KeycloakDeploymentDependentResource().initialDesired(kc, context);
            objects.add(server);
            objects.add(new KeycloakServiceDependentResource().desired(kc, context));
            objects.add(new KeycloakDiscoveryServiceDependentResource().desired(kc, context));
            if (KeycloakIngressDependentResource.isIngressEnabled(kc)) {
                objects.add(new KeycloakIngressDependentResource().desired(kc, context));
            }
            if (NetworkPolicySpec.isNetworkPolicyEnabled(kc)) {
                objects.add(new KeycloakNetworkPolicyDependentResource().desired(kc, context));
            }

            for (String document : documents) {
                KeycloakRealmImport realm = Serialization.unmarshal(document, KeycloakRealmImport.class);
                Context<KeycloakRealmImport> realmContext = context(release);
                var workflow = realmContext.managedWorkflowAndDependentResourceContext();
                // The Job builder edits the StatefulSet it is given.
                Mockito.when(workflow.get(ContextUtils.OLD_DEPLOYMENT_KEY, StatefulSet.class))
                        .thenReturn(Optional.of(Serialization.clone(server)));
                Mockito.when(workflow.getMandatory(ContextUtils.KEYCLOAK, Keycloak.class)).thenReturn(kc);
                objects.add(new KeycloakRealmImportJobDependentResource().desired(realm, realmContext));
            }

            StringBuilder out = new StringBuilder(
                    "# Built by the official keycloak-operator " + release + ". Written by ../record/record.sh.\n");
            for (HasMetadata object : objects) {
                String yaml = Serialization.asYaml(object);
                out.append(yaml.startsWith("---") ? "" : "---\n").append(yaml);
            }
            Files.writeString(Path.of(args[2]).resolve(input.getFileName()), out.toString());
        }
    }

    /** A cluster with no StatefulSet yet, where every Secret and ConfigMap asked for exists. */
    @SuppressWarnings("unchecked")
    static <P extends HasMetadata> Context<P> context(String release) {
        // The values of the official application.properties, with the release image.
        Config config = () -> new Config.Keycloak() {
            public String image() { return "quay.io/keycloak/keycloak:" + release; }
            public String imagePullPolicy() { return "Always"; }
            public boolean startOptimized() { return false; }
            public int pollIntervalSeconds() { return 60; }
            public long updatePodDeadlineSeconds() { return 300; }
            public Map<String, String> podLabels() { return Map.of(); }
            public Config.ResourceRequirements resources() {
                return new Config.ResourceRequirements() {
                    public Resources requests() { return () -> new Quantity("1700", "Mi"); }
                    public Resources limits() { return () -> new Quantity("2", "Gi"); }
                };
            }
        };

        Context<P> context = Mockito.mock(Context.class, Mockito.RETURNS_DEEP_STUBS);
        KubernetesClient client = Mockito.mock(KubernetesClient.class, Mockito.RETURNS_DEEP_STUBS);
        Mockito.when(context.getClient()).thenReturn(client);
        stub(client, Secret.class, new SecretBuilder().addToData("any", "").build());
        stub(client, ConfigMap.class, new ConfigMapBuilder().addToData("any", "").build());

        ManagedWorkflowAndDependentResourceContext workflow = Mockito.mock(ManagedWorkflowAndDependentResourceContext.class);
        Mockito.when(context.managedWorkflowAndDependentResourceContext()).thenReturn(workflow);
        Mockito.when(workflow.get(ContextUtils.OLD_DEPLOYMENT_KEY, StatefulSet.class)).thenReturn(Optional.empty());
        Mockito.when(workflow.getMandatory(ContextUtils.OPERATOR_CONFIG_KEY, Config.class)).thenReturn(config);
        Mockito.when(workflow.getMandatory(ContextUtils.WATCHED_RESOURCES_KEY, WatchedResources.class))
                .thenReturn(new WatchedResources());
        Mockito.when(workflow.getMandatory(ContextUtils.DIST_CONFIGURATOR_KEY, KeycloakDistConfigurator.class))
                .thenReturn(new KeycloakDistConfigurator());
        return context;
    }

    @SuppressWarnings("unchecked")
    static <T extends HasMetadata> void stub(KubernetesClient client, Class<T> type, T found) {
        MixedOperation<T, KubernetesResourceList<T>, Resource<T>> all = Mockito.mock(MixedOperation.class);
        NonNamespaceOperation<T, KubernetesResourceList<T>, Resource<T>> inNamespace = Mockito.mock(NonNamespaceOperation.class);
        Resource<T> one = Mockito.mock(Resource.class);
        Mockito.doReturn(all).when(client).resources(type);
        Mockito.when(all.inNamespace(Mockito.anyString())).thenReturn(inNamespace);
        Mockito.when(inNamespace.withName(Mockito.anyString())).thenReturn(one);
        Mockito.when(one.get()).thenReturn(found);
    }
}
