#![doc = include_str!("../README.md")]

mod checks;
mod collection;
mod provider;
mod registry;
#[cfg(test)]
mod tests;

pub use collection::ServiceCollection;
pub use provider::ServiceProvider;
