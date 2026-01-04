package com.starkIndustries.oAuth2.configurations;

import com.fasterxml.jackson.annotation.JsonTypeInfo;
import org.springframework.cache.CacheManager;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.cache.RedisCacheConfiguration;
import org.springframework.data.redis.cache.RedisCacheManager;
import org.springframework.data.redis.connection.RedisConfiguration;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.serializer.*;
import tools.jackson.databind.ObjectMapper;

@Configuration
public class RedisConfigurations {

    @Bean
    public RedisConnectionFactory getRedisConnectionFactory(){
        return new LettuceConnectionFactory();
    }

    @Bean
    public RedisTemplate<String,Object> getRedisTemplate(RedisConnectionFactory redisConnectionFactory){

        RedisTemplate<String,Object> redisTemplate = new RedisTemplate<>();

        redisTemplate.setConnectionFactory(redisConnectionFactory);

        redisTemplate.setKeySerializer(new StringRedisSerializer());
        redisTemplate.setHashKeySerializer(new StringRedisSerializer());

        redisTemplate.setValueSerializer(new JacksonJsonRedisSerializer<Object>(Object.class));
        redisTemplate.setHashValueSerializer(new JacksonJsonRedisSerializer<Object>(Object.class));

        redisTemplate.afterPropertiesSet();

        return redisTemplate;
    }

//    public Jackson2JsonRedisSerializer<Object> getJackson2JsonSerializable(){
//
//        ObjectMapper objectMapper = new ObjectMapper();
//
//        objectMapper.activateDefaultTyping(
//                LaissezFaireSubTypeValidator.instance,
//                ObjectMapper.DefaultTyping.NON_FINAL,
//                JsonTypeInfo.As.PROPERTY
//        );
//
//        return new Jackson2JsonRedisSerializer<Object>(objectMapper,Object.class);
//
//    }

    @Bean
    public CacheManager getCacheManager(RedisConnectionFactory redisConnectionFactory){

        RedisCacheConfiguration redisConfiguration = RedisCacheConfiguration.defaultCacheConfig()
                .serializeKeysWith(RedisSerializationContext.SerializationPair.fromSerializer(new StringRedisSerializer()))
                .serializeValuesWith(RedisSerializationContext.SerializationPair.fromSerializer(new JacksonJsonRedisSerializer<Object>(Object.class)));

        return RedisCacheManager.builder(redisConnectionFactory)
                .cacheDefaults(redisConfiguration)
                .build();

    }
}
