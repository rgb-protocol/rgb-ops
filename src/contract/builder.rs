// RGB ops library for working with smart contracts on Bitcoin & Lightning
//
// SPDX-License-Identifier: Apache-2.0
//
// Written in 2019-2024 by
//     Dr Maxim Orlovsky <orlovsky@lnp-bp.org>
//
// Copyright (C) 2019-2024 LNP/BP Standards Association. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#![allow(clippy::result_large_err)]

use std::collections::BTreeMap;

use amplify::confinement::{Confined, NonEmptyOrdSet, TinyOrdMap, U16};
use amplify::{confinement, Wrapper};
use invoice::Amount;
use jiff::Timestamp;
use rgb::assignments::AssignVec;
use rgb::validation::{SchemaRules, ValidationConfig, ValidationError};
use rgb::{
    Assign, AssignmentType, Assignments, ChainNet, ContractId, ExposedSeal, FungibleType, Genesis,
    GenesisSeal, GlobalState, GraphSeal, Identity, Layer1, MetadataError, Opout, OwnedStateSchema,
    RevealedData, RevealedValue, Schema, Transition, TransitionType, TypedAssigns,
};
use rgbcore::{GlobalStateSchema, GlobalStateType, MetaType, Metadata};
use strict_encoding::{FieldName, SerializeError, StrictSerialize};
use strict_types::{decode, SemId, TypeSystem};

use crate::containers::{BuilderSeal, ConsignmentVer, Contract, ValidConsignment};
use crate::contract::resolver::DumbResolver;
use crate::contract::AllocatedState;
use crate::persistence::Inconsistency;

#[derive(Clone, Eq, PartialEq, Debug, Display, Error, From)]
#[display(doc_comments)]
pub enum BuilderError {
    #[from]
    #[display(inner)]
    MetadataInvalid(MetadataError),

    /// unknown owned state name `{0}`.
    InvalidStateField(FieldName),

    /// state `{0}` provided to the builder has invalid type.
    InvalidStateType(AssignmentType),

    /// cannot assign state to the null outpoint (all-zero txid, vout 0xFFFFFFFF): such a seal can
    /// never be closed and the assigned state would be permanently lost.
    NullSeal,

    /// {0} is not supported by the contract genesis.
    InvalidLayer1(Layer1),

    #[from]
    #[display(inner)]
    StrictEncode(SerializeError),

    #[from]
    #[display(inner)]
    Reify(decode::Error),

    #[from]
    #[display(inner)]
    Confinement(confinement::Error),

    #[from]
    #[display(doc_comments)]
    Inconsistency(Inconsistency),

    #[from]
    #[display(inner)]
    ContractInconsistency(ValidationError),
}

#[derive(Clone, Debug)]
pub struct ContractBuilder {
    builder: OperationBuilder<GenesisSeal>,
    rules: SchemaRules,
    issuer: Identity,
    chain_net: ChainNet,
}

impl ContractBuilder {
    pub fn with(issuer: Identity, rules: SchemaRules, chain_net: ChainNet) -> Self {
        let builder = OperationBuilder::with(rules.schema().clone(), rules.types().clone());
        Self {
            builder,
            rules,
            issuer,
            chain_net,
        }
    }

    pub fn type_system(&self) -> &TypeSystem { self.builder.type_system() }

    #[inline]
    pub fn global_type(&self, name: impl Into<FieldName>) -> GlobalStateType {
        self.builder.global_type(name)
    }

    #[inline]
    pub fn meta_name(&self, type_id: MetaType) -> &FieldName { self.builder.meta_name(type_id) }

    #[inline]
    pub fn add_metadata(
        mut self,
        name: impl Into<FieldName>,
        value: impl StrictSerialize,
    ) -> Result<Self, BuilderError> {
        self.builder = self.builder.add_metadata(name, value)?;
        Ok(self)
    }

    #[inline]
    pub fn add_metadata_raw(
        mut self,
        type_id: MetaType,
        value: impl StrictSerialize,
    ) -> Result<Self, BuilderError> {
        self.builder = self.builder.add_metadata_raw(type_id, value)?;
        Ok(self)
    }

    #[inline]
    pub fn add_global_state(
        mut self,
        name: impl Into<FieldName>,
        value: impl StrictSerialize,
    ) -> Result<Self, BuilderError> {
        self.builder = self.builder.add_global_state(name, value)?;
        Ok(self)
    }

    #[inline]
    pub fn add_global_state_raw(
        mut self,
        type_id: GlobalStateType,
        value: impl StrictSerialize,
    ) -> Result<Self, BuilderError> {
        self.builder = self.builder.add_global_state_raw(type_id, value)?;
        Ok(self)
    }

    pub fn add_rights(
        mut self,
        name: impl Into<FieldName>,
        seal: impl Into<BuilderSeal<GenesisSeal>>,
    ) -> Result<Self, BuilderError> {
        let seal = seal.into();
        self.builder = self.builder.add_rights(name, seal)?;
        Ok(self)
    }

    pub fn add_rights_raw(
        mut self,
        type_id: AssignmentType,
        seal: impl Into<BuilderSeal<GenesisSeal>>,
    ) -> Result<Self, BuilderError> {
        let seal = seal.into();
        self.builder = self.builder.add_rights_raw(type_id, seal)?;
        Ok(self)
    }

    pub fn add_fungible_state(
        mut self,
        name: impl Into<FieldName>,
        seal: impl Into<BuilderSeal<GenesisSeal>>,
        value: impl Into<Amount>,
    ) -> Result<Self, BuilderError> {
        let seal = seal.into();
        self.builder = self.builder.add_fungible_state(name, seal, value)?;
        Ok(self)
    }

    pub fn add_fungible_state_raw(
        mut self,
        type_id: AssignmentType,
        seal: impl Into<BuilderSeal<GenesisSeal>>,
        value: impl Into<Amount>,
    ) -> Result<Self, BuilderError> {
        let state = RevealedValue::new(value.into());
        self.builder = self.builder.add_fungible_state_raw(type_id, seal, state)?;
        Ok(self)
    }

    pub fn add_data(
        mut self,
        name: impl Into<FieldName>,
        seal: impl Into<BuilderSeal<GenesisSeal>>,
        value: impl StrictSerialize,
    ) -> Result<Self, BuilderError> {
        let seal = seal.into();
        self.builder = self.builder.add_data(name, seal, value)?;
        Ok(self)
    }

    pub fn add_data_raw(
        mut self,
        type_id: AssignmentType,
        seal: impl Into<BuilderSeal<GenesisSeal>>,
        state: RevealedData,
    ) -> Result<Self, BuilderError> {
        let seal = seal.into();
        self.builder = self.builder.add_data_raw(type_id, seal, state)?;
        Ok(self)
    }

    pub fn issue_contract(self) -> Result<ValidConsignment<false>, BuilderError> {
        self.issue_contract_raw(Timestamp::now().as_second())
    }

    pub fn issue_contract_raw(
        self,
        timestamp: i64,
    ) -> Result<ValidConsignment<false>, BuilderError> {
        let (schema, global, assignments, _types, metadata) = self.builder.complete();

        let genesis = Genesis {
            ffv: none!(),
            schema_id: schema.schema_id(),
            timestamp,
            chain_net: self.chain_net,
            seal_closing_strategy: Default::default(),
            metadata,
            globals: global,
            assignments,
            issuer: self.issuer,
        };

        let contract = Contract {
            version: ConsignmentVer::V1,
            transfer: false,
            genesis,
            bundles: none!(),
        };

        let validation_config = ValidationConfig {
            chain_net: self.chain_net,
            ..Default::default()
        };
        let valid_contract = contract.validate(&self.rules, &DumbResolver, &validation_config)?;

        Ok(valid_contract)
    }
}

#[derive(Clone, Debug)]
pub struct TransitionBuilder {
    contract_id: ContractId,
    builder: OperationBuilder<GraphSeal>,
    nonce: u64,
    transition_type: TransitionType,
    inputs: Confined<BTreeMap<Opout, AllocatedState>, 0, U16>,
}

impl TransitionBuilder {
    pub fn named_transition(
        contract_id: ContractId,
        schema: Schema,
        transition_name: impl Into<FieldName>,
        types: TypeSystem,
    ) -> Result<Self, BuilderError> {
        let transition_type = schema.transition_type(transition_name);
        Ok(Self::with(contract_id, schema, transition_type, types))
    }

    pub fn with(
        contract_id: ContractId,
        schema: Schema,
        transition_type: TransitionType,
        types: TypeSystem,
    ) -> Self {
        Self {
            contract_id,
            builder: OperationBuilder::with(schema, types),
            nonce: u64::MAX,
            transition_type,
            inputs: none!(),
        }
    }

    pub fn type_system(&self) -> &TypeSystem { self.builder.type_system() }

    pub fn transition_type(&self) -> TransitionType { self.transition_type }

    pub fn set_nonce(mut self, nonce: u64) -> Self {
        self.nonce = nonce;
        self
    }

    #[inline]
    pub fn add_metadata(
        mut self,
        name: impl Into<FieldName>,
        value: impl StrictSerialize,
    ) -> Result<Self, BuilderError> {
        self.builder = self.builder.add_metadata(name, value)?;
        Ok(self)
    }

    #[inline]
    pub fn add_metadata_raw(
        mut self,
        type_id: MetaType,
        value: impl StrictSerialize,
    ) -> Result<Self, BuilderError> {
        self.builder = self.builder.add_metadata_raw(type_id, value)?;
        Ok(self)
    }

    #[inline]
    pub fn add_global_state(
        mut self,
        name: impl Into<FieldName>,
        value: impl StrictSerialize,
    ) -> Result<Self, BuilderError> {
        self.builder = self.builder.add_global_state(name, value)?;
        Ok(self)
    }

    pub fn add_input(mut self, opout: Opout, state: AllocatedState) -> Result<Self, BuilderError> {
        self.inputs.insert(opout, state)?;
        Ok(self)
    }

    #[inline]
    pub fn assignment_type(&self, name: impl Into<FieldName>) -> AssignmentType {
        self.builder.assignment_type(name)
    }

    #[inline]
    pub fn global_type(&self, name: impl Into<FieldName>) -> GlobalStateType {
        self.builder.global_type(name)
    }

    #[inline]
    pub fn meta_name(&self, type_id: MetaType) -> &FieldName { self.builder.meta_name(type_id) }

    pub fn add_owned_state_raw(
        mut self,
        type_id: AssignmentType,
        seal: impl Into<BuilderSeal<GraphSeal>>,
        state: AllocatedState,
    ) -> Result<Self, BuilderError> {
        self.builder = self.builder.add_owned_state_raw(type_id, seal, state)?;
        Ok(self)
    }

    pub fn add_rights(
        mut self,
        name: impl Into<FieldName>,
        seal: impl Into<BuilderSeal<GraphSeal>>,
    ) -> Result<Self, BuilderError> {
        self.builder = self.builder.add_rights(name, seal)?;
        Ok(self)
    }

    pub fn add_rights_raw(
        mut self,
        type_id: AssignmentType,
        seal: impl Into<BuilderSeal<GraphSeal>>,
    ) -> Result<Self, BuilderError> {
        self.builder = self.builder.add_rights_raw(type_id, seal)?;
        Ok(self)
    }

    pub fn add_fungible_state(
        mut self,
        name: impl Into<FieldName>,
        seal: impl Into<BuilderSeal<GraphSeal>>,
        value: impl Into<Amount>,
    ) -> Result<Self, BuilderError> {
        self.builder = self.builder.add_fungible_state(name, seal, value)?;
        Ok(self)
    }

    pub fn add_fungible_state_raw(
        mut self,
        type_id: AssignmentType,
        seal: impl Into<BuilderSeal<GraphSeal>>,
        value: impl Into<Amount>,
    ) -> Result<Self, BuilderError> {
        let state = RevealedValue::new(value.into());
        self.builder = self.builder.add_fungible_state_raw(type_id, seal, state)?;
        Ok(self)
    }

    pub fn add_data(
        mut self,
        name: impl Into<FieldName>,
        seal: impl Into<BuilderSeal<GraphSeal>>,
        value: impl StrictSerialize,
    ) -> Result<Self, BuilderError> {
        self.builder = self.builder.add_data(name, seal, value)?;
        Ok(self)
    }

    pub fn add_data_raw(
        mut self,
        type_id: AssignmentType,
        seal: impl Into<BuilderSeal<GraphSeal>>,
        state: RevealedData,
    ) -> Result<Self, BuilderError> {
        self.builder = self.builder.add_data_raw(type_id, seal, state)?;
        Ok(self)
    }

    pub fn has_inputs(&self) -> bool { !self.inputs.is_empty() }

    pub fn complete_transition(self) -> Result<Transition, BuilderError> {
        let (_, global, assignments, _, metadata) = self.builder.complete();

        let transition = Transition {
            ffv: none!(),
            contract_id: self.contract_id,
            nonce: self.nonce,
            transition_type: self.transition_type,
            metadata,
            globals: global,
            inputs: NonEmptyOrdSet::from_iter_checked(self.inputs.into_keys()).into(),
            assignments,
            signature: none!(),
        };

        // TODO: Validate against schema

        Ok(transition)
    }
}

/// Assignments of one type, kept in insertion order; the same seal may appear more than once, as
/// consensus allows. They get sorted by seal on completion.
type AssignList<T> = Confined<Vec<T>, 1, U16>;

#[derive(Clone, Debug)]
pub struct OperationBuilder<Seal: ExposedSeal> {
    schema: Schema,

    global: GlobalState,
    meta: Metadata,
    rights: TinyOrdMap<AssignmentType, AssignList<BuilderSeal<Seal>>>,
    fungible: TinyOrdMap<AssignmentType, AssignList<(BuilderSeal<Seal>, RevealedValue)>>,
    data: TinyOrdMap<AssignmentType, AssignList<(BuilderSeal<Seal>, RevealedData)>>,
    types: TypeSystem,
}

impl<Seal: ExposedSeal> OperationBuilder<Seal> {
    fn with(schema: Schema, types: TypeSystem) -> Self {
        OperationBuilder {
            schema,

            global: none!(),
            meta: none!(),
            rights: none!(),
            fungible: none!(),
            data: none!(),

            types,
        }
    }

    fn type_system(&self) -> &TypeSystem { &self.types }

    fn assignment_type(&self, name: impl Into<FieldName>) -> AssignmentType {
        self.schema.assignment_type(name)
    }

    fn meta_type(&self, name: impl Into<FieldName>) -> MetaType { self.schema.meta_type(name) }

    fn meta_name(&self, ty: MetaType) -> &FieldName { self.schema.meta_name(ty) }

    fn global_type(&self, name: impl Into<FieldName>) -> GlobalStateType {
        self.schema.global_type(name)
    }

    #[inline]
    fn state_schema(&self, type_id: AssignmentType) -> &OwnedStateSchema {
        &self
            .schema
            .owned_types
            .get(&type_id)
            .expect("schema should support the assignment type: must be checked by the constructor")
            .owned_state_schema
    }

    #[inline]
    fn meta_schema(&self, type_id: MetaType) -> &SemId {
        &self
            .schema
            .meta_types
            .get(&type_id)
            .expect("schema should support the meta type: must be checked by the constructor")
            .sem_id
    }

    #[inline]
    fn global_schema(&self, type_id: GlobalStateType) -> &GlobalStateSchema {
        &self
            .schema
            .global_types
            .get(&type_id)
            .expect(
                "schema should support the global state type: must be checked by the constructor",
            )
            .global_state_schema
    }

    pub fn add_metadata(
        self,
        name: impl Into<FieldName>,
        value: impl StrictSerialize,
    ) -> Result<Self, BuilderError> {
        let type_id = self.meta_type(name);
        self.add_metadata_raw(type_id, value)
    }

    pub fn add_metadata_raw(
        mut self,
        type_id: MetaType,
        value: impl StrictSerialize,
    ) -> Result<Self, BuilderError> {
        let serialized = value.to_strict_serialized::<{ u16::MAX as usize }>()?;

        let sem_id = self.meta_schema(type_id);
        self.types.strict_deserialize_type(*sem_id, &serialized)?;
        self.meta.add_value(type_id, serialized.into())?;
        Ok(self)
    }

    pub fn add_global_state(
        self,
        name: impl Into<FieldName>,
        value: impl StrictSerialize,
    ) -> Result<Self, BuilderError> {
        let type_id = self.global_type(name);
        self.add_global_state_raw(type_id, value)
    }

    pub fn add_global_state_raw(
        mut self,
        type_id: GlobalStateType,
        value: impl StrictSerialize,
    ) -> Result<Self, BuilderError> {
        let serialized = value.to_strict_serialized::<{ u16::MAX as usize }>()?;

        // Check value matches type requirements
        let sem_id = self.global_schema(type_id).sem_id;
        self.types.strict_deserialize_type(sem_id, &serialized)?;

        self.global.add_state(type_id, serialized.into())?;

        Ok(self)
    }

    /// Rejects assigning state to the null outpoint (all-zero txid, vout 0xFFFFFFFF). Such a seal
    /// can never be closed, so the state would be permanently lost. Only revealed seals carrying a
    /// concrete outpoint can be inspected: a witness-vout seal is never null, while a concealed
    /// seal hides its outpoint, so one made on the null outpoint is not detected here.
    fn ensure_not_null_seal(seal: &BuilderSeal<Seal>) -> Result<(), BuilderError> {
        if let BuilderSeal::Revealed(seal) = seal {
            if seal.outpoint().is_some_and(|outpoint| outpoint.is_null()) {
                return Err(BuilderError::NullSeal);
            }
        }
        Ok(())
    }

    fn add_owned_state_raw(
        self,
        type_id: AssignmentType,
        seal: impl Into<BuilderSeal<Seal>>,
        state: AllocatedState,
    ) -> Result<Self, BuilderError> {
        match state {
            AllocatedState::Void => self.add_rights_raw(type_id, seal),
            AllocatedState::Amount(value) => self.add_fungible_state_raw(type_id, seal, value),
            AllocatedState::Data(data) => self.add_data_raw(type_id, seal, data),
        }
    }

    fn add_rights(
        self,
        name: impl Into<FieldName>,
        seal: impl Into<BuilderSeal<Seal>>,
    ) -> Result<Self, BuilderError> {
        let type_id = self.assignment_type(name);
        self.add_rights_raw(type_id, seal)
    }

    fn add_rights_raw(
        mut self,
        type_id: AssignmentType,
        seal: impl Into<BuilderSeal<Seal>>,
    ) -> Result<Self, BuilderError> {
        let state_schema = self.state_schema(type_id);
        if *state_schema != OwnedStateSchema::Declarative {
            return Err(BuilderError::InvalidStateType(type_id));
        }

        let seal = seal.into();
        Self::ensure_not_null_seal(&seal)?;
        match self.rights.get_mut(&type_id) {
            Some(assignments) => {
                assignments.push(seal)?;
            }
            None => {
                self.rights.insert(type_id, Confined::with(seal))?;
            }
        }

        Ok(self)
    }

    fn add_fungible_state(
        self,
        name: impl Into<FieldName>,
        seal: impl Into<BuilderSeal<Seal>>,
        value: impl Into<Amount>,
    ) -> Result<Self, BuilderError> {
        let type_id = self.assignment_type(name);
        let state = RevealedValue::new(value.into());
        self.add_fungible_state_raw(type_id, seal, state)
    }

    fn add_fungible_state_raw(
        mut self,
        type_id: AssignmentType,
        seal: impl Into<BuilderSeal<Seal>>,
        state: RevealedValue,
    ) -> Result<Self, BuilderError> {
        let state_schema = self.state_schema(type_id);
        if *state_schema != OwnedStateSchema::Fungible(FungibleType::Unsigned64Bit) {
            return Err(BuilderError::InvalidStateType(type_id));
        }

        let seal = seal.into();
        Self::ensure_not_null_seal(&seal)?;
        match self.fungible.get_mut(&type_id) {
            Some(assignments) => {
                assignments.push((seal, state))?;
            }
            None => {
                self.fungible
                    .insert(type_id, Confined::with((seal, state)))?;
            }
        }

        Ok(self)
    }

    fn add_data(
        self,
        name: impl Into<FieldName>,
        seal: impl Into<BuilderSeal<Seal>>,
        value: impl StrictSerialize,
    ) -> Result<Self, BuilderError> {
        let serialized = value.to_strict_serialized::<U16>()?;
        let state = RevealedData::from(serialized);

        let type_id = self.assignment_type(name);
        self.add_data_raw(type_id, seal, state)
    }

    fn add_data_raw(
        mut self,
        type_id: AssignmentType,
        seal: impl Into<BuilderSeal<Seal>>,
        state: RevealedData,
    ) -> Result<Self, BuilderError> {
        let state_schema = self.state_schema(type_id);
        if let OwnedStateSchema::Structured(_) = *state_schema {
            let seal = seal.into();
            Self::ensure_not_null_seal(&seal)?;
            match self.data.get_mut(&type_id) {
                Some(assignments) => {
                    assignments.push((seal, state))?;
                }
                None => {
                    self.data.insert(type_id, Confined::with((seal, state)))?;
                }
            }
        } else {
            return Err(BuilderError::InvalidStateType(type_id));
        }
        Ok(self)
    }

    fn complete(self) -> (Schema, GlobalState, Assignments<Seal>, TypeSystem, Metadata) {
        let owned_state = self.fungible.into_iter().map(|(id, vec)| {
            let mut vec = vec.release();
            vec.sort_by_key(|(seal, _)| *seal);
            let vec = vec
                .into_iter()
                .map(|(seal, value)| Assign { seal, state: value })
                .collect::<Vec<_>>();
            let state = Confined::try_from_iter(vec).expect("at least one element");
            let state = TypedAssigns::Fungible(AssignVec::with(state));
            (id, state)
        });
        let owned_data = self.data.into_iter().map(|(id, vec)| {
            let mut vec = vec.release();
            vec.sort_by_key(|(seal, _)| *seal);
            let vec_data = vec
                .into_iter()
                .map(|(seal, value)| Assign { seal, state: value });
            let state_data = Confined::try_from_iter(vec_data).expect("at least one element");
            let state_data = TypedAssigns::Structured(AssignVec::with(state_data));
            (id, state_data)
        });
        let owned_rights = self.rights.into_iter().map(|(id, vec)| {
            let mut vec = vec.release();
            vec.sort();
            let vec_data = vec.into_iter().map(|seal| Assign {
                seal,
                state: none!(),
            });
            let state_data = Confined::try_from_iter(vec_data).expect("at least one element");
            let state_data = TypedAssigns::Declarative(AssignVec::with(state_data));
            (id, state_data)
        });

        let owned_state = Confined::try_from_iter(owned_state).expect("same size");
        let owned_data = Confined::try_from_iter(owned_data).expect("same size");
        let owned_rights = Confined::try_from_iter(owned_rights).expect("same size");

        let mut assignments = Assignments::from_inner(owned_state);
        assignments
            .extend(Assignments::from_inner(owned_data).into_inner())
            .expect("too many assignments");
        assignments
            .extend(Assignments::from_inner(owned_rights).into_inner())
            .expect("too many assignments");

        (self.schema, self.global, assignments, self.types, self.meta)
    }
}

#[cfg(test)]
mod test {
    use amplify::ByteArray;
    use rgb::{AssignmentDetails, OpId};
    use strict_encoding::StrictDumb;

    use super::*;

    const FUNGIBLE: AssignmentType = AssignmentType::with(1);
    const RIGHTS: AssignmentType = AssignmentType::with(2);

    fn builder() -> TransitionBuilder {
        let mut schema = Schema::strict_dumb();
        for (ty, owned_state_schema) in [
            (FUNGIBLE, OwnedStateSchema::Fungible(FungibleType::Unsigned64Bit)),
            (RIGHTS, OwnedStateSchema::Declarative),
        ] {
            let details = AssignmentDetails {
                owned_state_schema,
                name: FieldName::strict_dumb(),
                default_transition: TransitionType::with(0),
            };
            schema.owned_types.insert(ty, details).unwrap();
        }
        TransitionBuilder::with(
            ContractId::strict_dumb(),
            schema,
            TransitionType::with(0),
            TypeSystem::default(),
        )
    }

    fn seal(vout: u32) -> BuilderSeal<GraphSeal> {
        BuilderSeal::Revealed(GraphSeal::with_blinded_vout(vout, 0))
    }

    #[test]
    fn inputs_up_to_consensus_limit() {
        let op = OpId::from_byte_array([1; 32]);
        let mut builder = builder();
        for no in 0..u16::MAX {
            builder = builder
                .add_input(Opout::new(op, FUNGIBLE, no), AllocatedState::Amount(1.into()))
                .unwrap();
        }
        let transition = builder
            .clone()
            .add_fungible_state_raw(FUNGIBLE, seal(0), 1u64)
            .unwrap()
            .complete_transition()
            .unwrap();
        assert_eq!(transition.inputs.len(), u16::MAX as usize);

        let res = builder.add_input(Opout::new(op, RIGHTS, 0), AllocatedState::Void);
        assert!(matches!(res, Err(BuilderError::Confinement(_))));
    }

    #[test]
    fn repeated_seals_are_kept() {
        let transition = builder()
            .add_input(
                Opout::new(OpId::from_byte_array([1; 32]), FUNGIBLE, 0),
                AllocatedState::Amount(6.into()),
            )
            .unwrap()
            .add_fungible_state_raw(FUNGIBLE, seal(1), 1u64)
            .unwrap()
            .add_fungible_state_raw(FUNGIBLE, seal(0), 2u64)
            .unwrap()
            .add_fungible_state_raw(FUNGIBLE, seal(1), 3u64)
            .unwrap()
            .add_rights_raw(RIGHTS, seal(0))
            .unwrap()
            .add_rights_raw(RIGHTS, seal(0))
            .unwrap()
            .complete_transition()
            .unwrap();

        // sorted by seal, repeated seals in insertion order
        let fungible = transition
            .assignments
            .get(&FUNGIBLE)
            .unwrap()
            .as_fungible()
            .iter()
            .map(|a| (a.seal, a.state.as_u64()))
            .collect::<Vec<_>>();
        assert_eq!(fungible, vec![(seal(0), 2), (seal(1), 1), (seal(1), 3)]);
        assert_eq!(transition.assignments.get(&RIGHTS).unwrap().len_u16(), 2);
    }
}
